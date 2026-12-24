// Package mcp implements a transparent JSON-RPC proxy for MCP servers.
// It intercepts tools/call requests and runs them through the Aegis policy engine
// before forwarding to the upstream server.
package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/scorer"
	"github.com/aegis-ai/aegis/internal/store"
)

// hopHeaders must not be forwarded to the upstream mcp server.
var hopHeaders = []string{
	"Authorization",
	"Cookie",
	"X-Aegis-Key",
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpLiveCfg holds the hot-swappable parts of the MCP proxy configuration.
type mcpLiveCfg struct {
	eval    *policy.Evaluator
	scoring scorer.ScoringConfig
}

func newMCPLiveCfg(cfg *policy.Config) *mcpLiveCfg {
	sc := scorer.ScoringConfig{SensitiveScore: cfg.Scoring.SensitiveToolScore}
	if len(cfg.Scoring.SensitiveTools) > 0 {
		sc.SensitiveTools = make(map[string]bool, len(cfg.Scoring.SensitiveTools))
		for _, t := range cfg.Scoring.SensitiveTools {
			sc.SensitiveTools[t] = true
		}
	}
	return &mcpLiveCfg{
		eval:    policy.NewEvaluator(cfg),
		scoring: sc,
	}
}

// Proxy sits in front of an MCP server and enforces Aegis policies.
type Proxy struct {
	upstream     *url.URL
	hashedAPIKey []byte
	store        *store.Store
	live         atomic.Pointer[mcpLiveCfg]
	client       *http.Client
}

// NewProxy creates a Proxy that forwards approved calls to upstream.
func NewProxy(upstream, apiKey string, db *store.Store, cfg *policy.Config) (*Proxy, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("api key is required for the mcp proxy")
	}
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url: %w", err)
	}
	h := sha256.Sum256([]byte(apiKey))
	p := &Proxy{
		upstream:     u,
		hashedAPIKey: h[:],
		store:        db,
		client:       &http.Client{Timeout: 30 * time.Second},
	}
	p.live.Store(newMCPLiveCfg(cfg))
	return p, nil
}

// SetConfig atomically replaces the evaluator and scoring config.
// Safe to call concurrently with in-flight requests.
func (p *Proxy) SetConfig(cfg *policy.Config) {
	p.live.Store(newMCPLiveCfg(cfg))
}

// Handler returns an http.Handler that proxies MCP requests.
func (p *Proxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /", p.handleRPC)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := p.store.Ping(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintln(w, `{"status":"error","error":"database unavailable"}`)
			return
		}
		_, _ = fmt.Fprintln(w, `{"status":"ok"}`)
	})
	return mux
}

func (p *Proxy) handleRPC(w http.ResponseWriter, r *http.Request) {
	// auth is always enforced — NewProxy rejects empty keys at construction time.
	// SHA-256 both sides before compare to prevent length-based side-channel leakage.
	provided := r.Header.Get("X-Aegis-Key")
	h := sha256.Sum256([]byte(provided))
	if subtle.ConstantTimeCompare(h[:], p.hashedAPIKey) != 1 {
		writeRPCError(w, nil, -32600, "unauthorized")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeRPCError(w, nil, -32700, "read error")
		return
	}

	req, err := decodeObject(body, "jsonrpc", "method", "params", "id")
	if err != nil {
		writeRPCError(w, nil, -32700, "parse error: "+err.Error())
		return
	}
	var method string
	if err := decodeField(req, "method", &method); err != nil {
		writeRPCError(w, nil, -32600, "invalid method")
		return
	}
	reqID := req["id"]

	// only intercept tool calls; everything else passes through untouched
	if method != "tools/call" {
		p.forward(w, r, body)
		return
	}

	params, err := decodeObject(req["params"], "name", "arguments")
	if err != nil {
		writeRPCError(w, reqID, -32602, "invalid params: "+err.Error())
		return
	}
	var tool string
	if err := decodeField(params, "name", &tool); err != nil {
		writeRPCError(w, reqID, -32602, "invalid tool name")
		return
	}
	var arguments map[string]any
	if err := decodeField(params, "arguments", &arguments); err != nil {
		writeRPCError(w, reqID, -32602, "invalid tool arguments")
		return
	}

	ctx := r.Context()
	sessionID := r.Header.Get("X-Session-ID")
	agentID := r.Header.Get("X-Agent-ID")
	if sessionID == "" {
		sessionID = uuid.New().String()
	}
	if agentID == "" {
		agentID = "mcp-client"
	}

	// Validate caller-supplied IDs to prevent log injection and unexpected chars in DB.
	if !isValidID(sessionID) || !isValidID(agentID) {
		writeRPCError(w, reqID, -32600, "invalid X-Session-ID or X-Agent-ID header")
		return
	}
	if !isValidID(tool) {
		writeRPCError(w, reqID, -32602, "invalid tool name")
		return
	}

	tx, err := p.store.BeginSession(ctx, sessionID, agentID, "")
	if err != nil {
		slog.Error("mcp: get session", "err", err)
		writeRPCError(w, reqID, -32603, "internal error")
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	sess := tx.Session
	// Reject cross-agent session access — same protection as the intercept API.
	if sess.AgentID != agentID {
		writeRPCError(w, reqID, -32600, "session belongs to a different agent")
		return
	}

	recentCount, err := tx.Store.CountRecentCalls(ctx, sessionID, time.Minute)
	if err != nil {
		slog.Error("mcp: count recent calls", "err", err)
		writeRPCError(w, reqID, -32603, "policy state unavailable")
		return
	}

	history, err := tx.Store.GetToolCallHistory(ctx, sessionID, 20)
	if err != nil {
		slog.Error("mcp: get history", "err", err)
		writeRPCError(w, reqID, -32603, "policy state unavailable")
		return
	}

	live := p.live.Load()
	score := scorer.Compute(sess, history, tool, recentCount, live.scoring)

	dec := live.eval.Evaluate(policy.EvalRequest{
		Tool:              tool,
		Session:           sess,
		ToolCallsPerMin:   float64(recentCount),
		ComputedRiskScore: score.Total,
		// +1 so the trigger fires on the call that crosses the threshold.
		ToolCallCount: float64(sess.ToolCallCount) + 1,
	})

	slog.Info("mcp intercept",
		"tool", tool,
		"session", sessionID,
		"decision", dec.Action,
		"risk", score.Total,
	)

	sess.RiskScore = score.Total
	sess.ToolCallCount++
	if err := tx.Store.UpdateSession(ctx, sess); err != nil {
		slog.Error("mcp: update session", "err", err)
		writeRPCError(w, reqID, -32603, "could not record policy state")
		return
	}
	if err := tx.Store.AppendToolCall(ctx, sessionID, store.ToolCall{
		Tool: tool, Decision: dec.Action, Timestamp: time.Now(),
	}); err != nil {
		slog.Error("mcp: append tool call", "err", err)
		writeRPCError(w, reqID, -32603, "could not record policy state")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		slog.Error("mcp: commit interception", "err", err)
		writeRPCError(w, reqID, -32603, "could not commit policy state")
		return
	}

	switch dec.Action {
	case "DENY":
		writeRPCError(w, reqID, -32603, fmt.Sprintf("denied by policy %q: %s", dec.Policy, dec.Reason))
		return
	case "DEFER":
		// The mcp proxy is synchronous json-rpc with no polling channel, so a
		// deferred call cannot wait for human approval here — fail closed.
		writeRPCError(w, reqID, -32603, fmt.Sprintf("call deferred by policy %q for human approval; DEFER is not supported over the mcp proxy — use the SDK", dec.Policy))
		return
	case "MODIFY":
		// Rewrite the tool arguments in place, then forward the modified request.
		if dec.Modify != nil {
			newParams, err := withField(params, "arguments", dec.Modify.Apply(arguments))
			if err == nil {
				body, err = withField(req, "params", json.RawMessage(newParams))
			}
			if err != nil {
				slog.Error("mcp: rewrite arguments", "err", err)
				writeRPCError(w, reqID, -32603, "could not apply policy modification")
				return
			}
		}
	}

	p.forward(w, r, body)
}

// forward proxies the raw body to the upstream, stripping hop-by-hop headers.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, body []byte) {
	target := *p.upstream
	target.Path = r.URL.Path
	target.RawQuery = r.URL.RawQuery

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		writeRPCError(w, nil, -32603, "proxy error")
		return
	}

	req.Header = r.Header.Clone()
	for _, h := range hopHeaders {
		req.Header.Del(h)
	}
	// The body was parsed as plain UTF-8 JSON, so the upstream must decode it that way.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Del("Content-Encoding")

	resp, err := p.client.Do(req)
	if err != nil {
		writeRPCError(w, nil, -32603, "upstream unreachable")
		return
	}
	defer resp.Body.Close()

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// isValidID reports whether s is a safe opaque identifier: 1–128 alphanumeric
// chars plus underscore, dash, and dot. Mirrors validateID in the proxy package.
func isValidID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func writeRPCError(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK) // JSON-RPC errors always use HTTP 200
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   rpcError{Code: code, Message: msg},
	})
}

// ListenAndServe starts the MCP proxy on addr. It blocks until ctx is cancelled.
func (p *Proxy) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:           addr,
		Handler:        p.Handler(),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 16, // 64 KB
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}


// Package mcp implements a JSON-RPC proxy for MCP servers that use the streamable
// HTTP transport. It runs tools/call requests through the policy engine before it
// forwards them to the upstream server.
package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/aegis-ai/aegis/internal/gate"
	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/store"
)

const maxBody = 1 << 20

// Options configures a Proxy.
type Options struct {
	Upstream string
	APIKey   string
	// BehindProxy trusts the reverse proxy's X-Forwarded-For entry for rate limiting.
	BehindProxy bool
	// Timeout bounds one upstream call, including a streamed response.
	Timeout time.Duration
}

// Proxy sits in front of an MCP server and enforces Aegis policies.
type Proxy struct {
	opts    Options
	store   *store.Store
	engine  *gate.Engine
	forward *httputil.ReverseProxy
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewProxy creates a Proxy that forwards approved calls to opts.Upstream.
func NewProxy(opts Options, db *store.Store, cfg *policy.Config) (*Proxy, error) {
	if opts.APIKey == "" {
		return nil, errors.New("api key is required for the mcp proxy")
	}
	upstream, err := url.Parse(opts.Upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url: %w", err)
	}
	if (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return nil, errors.New("upstream must be an http or https URL with a host")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	return &Proxy{
		opts:   opts,
		store:  db,
		engine: gate.NewEngine(db, cfg),
		forward: &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.Out.URL.Scheme = upstream.Scheme
				r.Out.URL.Host = upstream.Host
				if r.In.URL.Path == "/" {
					r.Out.URL.Path = upstream.Path
					r.Out.URL.RawPath = upstream.RawPath
				}
				r.Out.Host = upstream.Host
				for _, h := range []string{"Authorization", "Cookie", "X-Aegis-Key", "Content-Encoding"} {
					r.Out.Header.Del(h)
				}
				// The body was parsed as plain UTF-8 JSON, so the upstream must decode it that way.
				r.Out.Header.Set("Content-Type", "application/json")
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				slog.Error("mcp: upstream", "err", err)
				writeRPCError(w, nil, -32603, "upstream unreachable")
			},
		},
	}, nil
}

// SetConfig atomically replaces the policy config. It is safe during requests.
func (p *Proxy) SetConfig(cfg *policy.Config) {
	p.engine.SetConfig(cfg)
}

// Handler returns an http.Handler that proxies MCP requests.
func (p *Proxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /", gate.Auth(p.opts.APIKey, p.opts.BehindProxy)(http.HandlerFunc(p.handleRPC)))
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeRPCError(w, nil, -32700, "could not read a request body of at most 1 MB")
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
	if method != "tools/call" {
		p.send(w, r, body)
		return
	}

	reqID := req["id"]
	params, err := decodeObject(req["params"], "name", "arguments")
	if err != nil {
		writeRPCError(w, reqID, -32602, "invalid params: "+err.Error())
		return
	}
	var tool string
	if err := decodeField(params, "name", &tool); err != nil || gate.ValidateID(tool) != nil {
		writeRPCError(w, reqID, -32602, "invalid tool name")
		return
	}
	var arguments map[string]any
	if err := decodeField(params, "arguments", &arguments); err != nil {
		writeRPCError(w, reqID, -32602, "invalid tool arguments")
		return
	}

	agentID := r.Header.Get("X-Agent-ID")
	if agentID == "" {
		agentID = "mcp-client"
	}
	session := sessionID(r.Header, agentID)
	if gate.ValidateID(session) != nil || gate.ValidateID(agentID) != nil {
		writeRPCError(w, reqID, -32600, "invalid X-Session-ID or X-Agent-ID header")
		return
	}

	res, err := p.engine.Decide(r.Context(), gate.Call{
		SessionID: session,
		AgentID:   agentID,
		Tool:      tool,
		Args:      arguments,
	})
	if errors.Is(err, gate.ErrSessionOwner) {
		writeRPCError(w, reqID, -32600, err.Error())
		return
	}
	if err != nil {
		slog.Error("mcp: intercept", "session", session, "err", err)
		writeRPCError(w, reqID, -32603, "could not evaluate or record policy state")
		return
	}

	switch res.Action {
	case "ALLOW", "MODIFY":
	case "DEFER":
		writeRPCError(w, reqID, -32603, fmt.Sprintf("policy %q requires human approval, which the mcp proxy does not support; use the SDK", res.Policy))
		return
	default:
		writeRPCError(w, reqID, -32603, fmt.Sprintf("denied by policy %q: %s", res.Policy, res.Reason))
		return
	}

	// Encode the decided arguments instead of passing the original bytes through.
	// Nested duplicate keys could otherwise reach the upstream with other values.
	if res.Args != nil {
		params["arguments"], err = json.Marshal(res.Args)
	}
	if err == nil {
		req["params"], err = json.Marshal(params)
	}
	if err == nil {
		body, err = json.Marshal(req)
	}
	if err != nil {
		slog.Error("mcp: encode call", "err", err)
		writeRPCError(w, reqID, -32603, "could not encode the evaluated call")
		return
	}
	p.send(w, r, body)
}

// sessionID returns the session that policy limits accumulate on. Standard MCP
// clients do not send X-Session-ID, so it falls back to a hash of the agent and the
// MCP transport session. A client that sends neither shares one session per agent;
// giving each call its own session would let it avoid every session limit.
func sessionID(h http.Header, agentID string) string {
	if id := h.Get("X-Session-ID"); id != "" {
		return id
	}
	sum := sha256.Sum256([]byte(agentID + "\x00" + h.Get("Mcp-Session-Id")))
	return "mcp-" + hex.EncodeToString(sum[:16])
}

// send forwards body to the upstream.
func (p *Proxy) send(w http.ResponseWriter, r *http.Request, body []byte) {
	ctx, cancel := context.WithTimeout(r.Context(), p.opts.Timeout)
	defer cancel()
	out := r.WithContext(ctx)
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.TransferEncoding = nil
	// An upgraded connection would carry messages past the policy engine.
	out.Header = r.Header.Clone()
	out.Header.Del("Upgrade")
	p.forward.ServeHTTP(w, out)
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
		WriteTimeout:   p.opts.Timeout + 15*time.Second,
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

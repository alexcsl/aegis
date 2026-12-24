package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/gate"
)

// interceptRequest is the body of POST /v1/intercept.
type interceptRequest struct {
	SessionID  string         `json:"session_id"`
	AgentID    string         `json:"agent_id"`
	Tool       string         `json:"tool"`
	Args       map[string]any `json:"args"`
	Context    string         `json:"context,omitempty"`
	CostUSD    float64        `json:"cost_usd,omitempty"`
	TokenCount int            `json:"token_count,omitempty"`
}

// interceptResponse is what the SDK receives after interception.
type interceptResponse struct {
	Decision  string  `json:"decision"`
	Reason    string  `json:"reason,omitempty"`
	Policy    string  `json:"policy,omitempty"`
	RiskScore float64 `json:"risk_score"`
	LatencyMs int64   `json:"latency_ms"`
	// DecisionID is set on DEFER: the id the SDK polls for resolution.
	DecisionID string `json:"decision_id,omitempty"`
	// ModifiedArgs is set on MODIFY: the rewritten args the SDK must execute with.
	ModifiedArgs map[string]any `json:"modified_args,omitempty"`
}

func (s *Server) handleIntercept(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	var req interceptRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.SessionID == "" || req.AgentID == "" || req.Tool == "" {
		gate.WriteError(w, http.StatusBadRequest, "session_id, agent_id, and tool are required")
		return
	}

	if err := gate.ValidateID(req.SessionID); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid session_id: "+err.Error())
		return
	}
	if err := gate.ValidateID(req.AgentID); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid agent_id: "+err.Error())
		return
	}
	if err := gate.ValidateID(req.Tool); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid tool name: "+err.Error())
		return
	}
	if req.CostUSD < 0 {
		gate.WriteError(w, http.StatusBadRequest, "cost_usd must be non-negative")
		return
	}
	if req.TokenCount < 0 {
		gate.WriteError(w, http.StatusBadRequest, "token_count must be non-negative")
		return
	}
	req.Context = sanitizeContext(req.Context)

	res, err := s.engine.Decide(r.Context(), gate.Call{
		SessionID:  req.SessionID,
		AgentID:    req.AgentID,
		Tool:       req.Tool,
		Args:       req.Args,
		Context:    req.Context,
		CostUSD:    req.CostUSD,
		TokenCount: req.TokenCount,
		CanWait:    true,
	})
	if errors.Is(err, gate.ErrSessionOwner) {
		gate.WriteError(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		slog.Error("intercept", "session", req.SessionID, "err", err)
		gate.WriteError(w, http.StatusInternalServerError, "could not evaluate or record policy state")
		return
	}

	resp := interceptResponse{
		Decision:   res.Action,
		Reason:     res.Reason,
		Policy:     res.Policy,
		RiskScore:  res.RiskScore,
		DecisionID: res.DecisionID,
	}
	if res.Action == "MODIFY" {
		resp.ModifiedArgs = res.Args
	}
	if res.Action == "DEFER" && res.Notify != "" {
		payload := webhookPayload{
			Event: "decision.deferred", DecisionID: res.DecisionID,
			SessionID: req.SessionID, AgentID: req.AgentID, Tool: req.Tool,
			Reason: res.Reason, Policy: res.Policy,
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			fireWebhook(ctx, res.Notify, payload)
		}()
	}
	resp.LatencyMs = time.Since(start).Milliseconds()

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	agentID := r.URL.Query().Get("agent_id")
	if id == "" {
		gate.WriteError(w, http.StatusBadRequest, "session id required")
		return
	}
	if agentID == "" {
		gate.WriteError(w, http.StatusBadRequest, "agent_id query param required")
		return
	}
	sess, err := s.store.GetSession(r.Context(), id)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	if sess == nil {
		gate.WriteError(w, http.StatusNotFound, "session not found")
		return
	}
	// validate ownership: prevent cross-agent session reads (IDOR)
	if sess.AgentID != agentID {
		gate.WriteError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleGetTraces(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session_id")
	agentID := r.URL.Query().Get("agent_id")
	if sessionID == "" {
		gate.WriteError(w, http.StatusBadRequest, "session_id query param required")
		return
	}
	if agentID == "" {
		gate.WriteError(w, http.StatusBadRequest, "agent_id query param required")
		return
	}
	// validate ownership before returning traces
	sess, err := s.store.GetSession(r.Context(), sessionID)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	if sess == nil || sess.AgentID != agentID {
		gate.WriteError(w, http.StatusNotFound, "session not found")
		return
	}
	limit, offset := parsePagination(r, 100, 500)
	traces, err := s.store.GetTraces(r.Context(), sessionID, limit, offset)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, traces)
}

// handleListSessions returns the most recently active sessions for an agent.
func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agent_id")
	if agentID == "" {
		gate.WriteError(w, http.StatusBadRequest, "agent_id query param required")
		return
	}
	limit, offset := parsePagination(r, 50, 200)
	sessions, err := s.store.ListSessions(r.Context(), agentID, limit, offset)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

// handleGetDecision lets the SDK poll a deferred decision for its resolution.
// Requires ?agent_id= and validates ownership to prevent cross-agent reads.
func (s *Server) handleGetDecision(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	agentID := r.URL.Query().Get("agent_id")
	if id == "" {
		gate.WriteError(w, http.StatusBadRequest, "decision id required")
		return
	}
	if err := gate.ValidateID(id); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid decision id")
		return
	}
	if agentID == "" {
		gate.WriteError(w, http.StatusBadRequest, "agent_id query param required")
		return
	}
	pd, err := s.store.GetPendingDecision(r.Context(), id)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	if pd == nil || pd.AgentID != agentID {
		gate.WriteError(w, http.StatusNotFound, "decision not found")
		return
	}
	writeJSON(w, http.StatusOK, pd)
}

// resolveRequest is the body of POST /v1/decisions/{id}/resolve.
type resolveRequest struct {
	Action string `json:"action"` // approve | reject
}

// handleResolveDecision is an operator action (admin-authed) that approves or
// rejects a pending decision. The agent then sees the new status on its next poll.
func (s *Server) handleResolveDecision(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		gate.WriteError(w, http.StatusBadRequest, "decision id required")
		return
	}
	if err := gate.ValidateID(id); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid decision id")
		return
	}
	var body resolveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		gate.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var status string
	switch body.Action {
	case "approve":
		status = "approved"
	case "reject":
		status = "rejected"
	default:
		gate.WriteError(w, http.StatusBadRequest, `action must be "approve" or "reject"`)
		return
	}
	updated, err := s.store.ResolvePendingDecision(r.Context(), id, status)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	if !updated {
		gate.WriteError(w, http.StatusConflict, "decision not found or already resolved")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": status})
}

// handleListDecisions returns pending decisions for an operator (admin-authed).
func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	decisions, err := s.store.ListPendingDecisions(r.Context(), 100)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, decisions)
}

// webhookPayload is the JSON body POSTed to a policy's notify URL.
type webhookPayload struct {
	Event      string `json:"event"`
	DecisionID string `json:"decision_id"`
	SessionID  string `json:"session_id"`
	AgentID    string `json:"agent_id"`
	Tool       string `json:"tool"`
	Reason     string `json:"reason,omitempty"`
	Policy     string `json:"policy,omitempty"`
}

// webhookClient is shared across notify deliveries; the URL comes from operator
// config (not user input), so this is not a user-controlled SSRF surface.
var webhookClient = &http.Client{Timeout: 5 * time.Second}

// fireWebhook POSTs payload to url, retrying up to 3 times with exponential backoff
// on network errors or 5xx responses. 4xx responses are not retried (misconfiguration).
func fireWebhook(parentCtx context.Context, url string, payload webhookPayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	backoff := time.Second
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(parentCtx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			slog.Error("webhook build", "url", url, "err", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := webhookClient.Do(req)
		if err == nil && resp.StatusCode < 500 {
			_ = resp.Body.Close()
			return
		}
		if resp != nil {
			slog.Warn("webhook attempt failed", "url", url, "attempt", attempt, "status", resp.StatusCode)
			_ = resp.Body.Close()
		} else {
			slog.Warn("webhook attempt failed", "url", url, "attempt", attempt, "err", err)
		}
		if attempt < 3 {
			t := time.NewTimer(backoff)
			select {
			case <-parentCtx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff *= 2
		}
	}
	slog.Error("webhook delivery failed after 3 attempts", "url", url)
}

// handleMetrics returns aggregated statistics over a time window (admin-authed).
// Accepts ?hours=N (default 24, max 168). Useful for monitoring without DB access.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 168 {
			hours = n
		}
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour)
	m, err := s.store.GetMetrics(r.Context(), since, hours)
	if err != nil {
		gate.WriteError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// sanitizeContext caps the free-text context/intent field and strips ASCII
// control characters to prevent log injection and DB surprises.
const maxContextLen = 1024

func sanitizeContext(s string) string {
	if len(s) > maxContextLen {
		s = s[:maxContextLen]
	}
	return strings.Map(func(r rune) rune {
		// Allow printable chars, space, tab, and newline; drop everything else.
		if r < 32 && r != '\t' && r != '\n' {
			return -1
		}
		return r
	}, s)
}

// parsePagination reads ?limit= and ?offset= from the request, applying the
// given defaults and a hard cap on limit to prevent oversized responses.
func parsePagination(r *http.Request, defaultLimit, maxLimit int) (limit, offset int) {
	limit = defaultLimit
	offset = 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	return
}


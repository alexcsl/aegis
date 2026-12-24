// Package gate makes and records policy decisions. The HTTP API and the MCP proxy
// share it, so a call gets the same evaluation, accounting, and audit trail on both.
package gate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/scorer"
	"github.com/aegis-ai/aegis/internal/store"
)

// ErrSessionOwner means the session belongs to a different agent.
var ErrSessionOwner = errors.New("session belongs to a different agent")

// Call is a tool call awaiting a decision. Its identifiers must pass ValidateID.
type Call struct {
	SessionID  string
	AgentID    string
	Tool       string
	Args       map[string]any
	Context    string
	CostUSD    float64
	TokenCount int
	// CanWait reports whether the caller can poll for approval. When false, a
	// DEFER decision creates no pending entry, because nothing would act on it.
	CanWait bool
}

// Result is a decision that has been committed to the database.
type Result struct {
	policy.Decision
	// Args are the arguments to execute with, rewritten when Action is MODIFY.
	Args       map[string]any
	RiskScore  float64
	DecisionID string
}

type liveConfig struct {
	eval    *policy.Evaluator
	scoring scorer.ScoringConfig
}

// Engine evaluates calls against the current policy config.
type Engine struct {
	store *store.Store
	live  atomic.Pointer[liveConfig]
}

func NewEngine(db *store.Store, cfg *policy.Config) *Engine {
	e := &Engine{store: db}
	e.SetConfig(cfg)
	return e
}

// SetConfig atomically replaces the policy config. It is safe during requests.
func (e *Engine) SetConfig(cfg *policy.Config) {
	e.live.Store(newLiveConfig(cfg))
}

// Preview returns the decision for tool as the first call of a new session.
func Preview(cfg *policy.Config, tool string) policy.Decision {
	_, dec := newLiveConfig(cfg).evaluate(&store.Session{ToolCallCount: 1}, nil, tool, 0)
	return dec
}

func newLiveConfig(cfg *policy.Config) *liveConfig {
	sc := scorer.ScoringConfig{SensitiveScore: cfg.Scoring.SensitiveToolScore}
	if len(cfg.Scoring.SensitiveTools) > 0 {
		sc.SensitiveTools = make(map[string]bool, len(cfg.Scoring.SensitiveTools))
		for _, t := range cfg.Scoring.SensitiveTools {
			sc.SensitiveTools[t] = true
		}
	}
	return &liveConfig{eval: policy.NewEvaluator(cfg), scoring: sc}
}

// evaluate scores and decides a call. sess must already count the call.
func (l *liveConfig) evaluate(sess *store.Session, history []store.ToolCall, tool string, recent int) (scorer.Score, policy.Decision) {
	score := scorer.Compute(sess, history, tool, recent, l.scoring)
	return score, l.eval.Evaluate(policy.EvalRequest{
		Tool:              tool,
		Session:           sess,
		ToolCallsPerMin:   float64(recent),
		ComputedRiskScore: score.Total,
		TokenCount:        float64(sess.TokenCount),
		ToolCallCount:     float64(sess.ToolCallCount),
	})
}

// Decide evaluates call and commits the decision, session counters, history, and
// audit trace in one transaction. On error nothing is recorded and the call must
// not run.
func (e *Engine) Decide(ctx context.Context, call Call) (*Result, error) {
	start := time.Now()
	tx, err := e.store.BeginSession(ctx, call.SessionID, call.AgentID, call.Context)
	if err != nil {
		return nil, fmt.Errorf("begin session: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	sess := tx.Session
	if sess.AgentID != call.AgentID {
		return nil, ErrSessionOwner
	}

	// Counted in SQL because the history fetch below is capped.
	recent, err := tx.Store.CountRecentCalls(ctx, call.SessionID, time.Minute)
	if err != nil {
		return nil, err
	}
	history, err := tx.Store.GetToolCallHistory(ctx, call.SessionID, 20)
	if err != nil {
		return nil, err
	}

	// Counters include this call, so a limit applies to the call that crosses it.
	sess.ToolCallCount++
	sess.CostUSD += call.CostUSD
	sess.TokenCount += call.TokenCount

	score, dec := e.live.Load().evaluate(sess, history, call.Tool, recent)
	sess.RiskScore = score.Total
	res := &Result{Decision: dec, Args: call.Args, RiskScore: score.Total}

	if res.Action == "MODIFY" {
		res.Args = res.Modify.Apply(call.Args)
	}
	recorded := sanitize(res.Args)
	if res.Action == "DEFER" && call.CanWait {
		res.DecisionID = uuid.NewString()
		if err := tx.Store.CreatePendingDecision(ctx, store.PendingDecision{
			ID:        res.DecisionID,
			SessionID: call.SessionID,
			AgentID:   call.AgentID,
			Tool:      call.Tool,
			Args:      recorded,
			Reason:    res.Reason,
			Policy:    res.Policy,
		}); err != nil {
			return nil, fmt.Errorf("record deferred decision: %w", err)
		}
	}
	if err := tx.Store.UpdateSession(ctx, sess); err != nil {
		return nil, fmt.Errorf("update session: %w", err)
	}
	now := time.Now()
	if err := tx.Store.AppendToolCall(ctx, call.SessionID, store.ToolCall{
		Tool: call.Tool, Args: recorded, Decision: res.Action, Timestamp: now, CostUSD: call.CostUSD,
	}); err != nil {
		return nil, fmt.Errorf("append tool call: %w", err)
	}
	if err := tx.Store.InsertTrace(ctx, store.Trace{
		TraceID:         uuid.NewString(),
		SessionID:       call.SessionID,
		AgentID:         call.AgentID,
		Timestamp:       now,
		Tool:            call.Tool,
		Input:           recorded,
		Decision:        res.Action,
		PolicyTriggered: res.Policy,
		RiskScore:       score.Total,
		LatencyMs:       time.Since(start).Milliseconds(),
		CostUSD:         call.CostUSD,
	}); err != nil {
		return nil, fmt.Errorf("insert trace: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	if res.Action == "DENY" || res.Action == "DEFER" {
		slog.Warn("aegis security event",
			"event", res.Action,
			"session", call.SessionID,
			"agent", call.AgentID,
			"tool", call.Tool,
			"policy", res.Policy,
			"reason", res.Reason,
			"risk_score", score.Total,
		)
	}
	return res, nil
}

// idPattern matches safe opaque identifiers: alphanumeric plus - _ .
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_\-.]+$`)

// ValidateID rejects IDs that are too long or contain characters outside the safe set.
// This prevents log poisoning and oversized key storage even with parameterized SQL.
func ValidateID(id string) error {
	if len(id) > 128 {
		return fmt.Errorf("must be at most 128 characters")
	}
	if !idPattern.MatchString(id) {
		return fmt.Errorf("must match [A-Za-z0-9_-.]")
	}
	return nil
}

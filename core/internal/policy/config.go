package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scoring holds tunable parameters for the risk scoring engine.
// If left empty, built-in defaults are used (see scorer.DefaultSensitiveTools).
type Scoring struct {
	// SensitiveTools overrides the built-in list of high-risk tool names.
	// When non-empty, only these tools raise the sensitivity signal.
	SensitiveTools []string `yaml:"sensitive_tools,omitempty"`
	// SensitiveToolScore is the sensitivity signal value for matched tools (default 0.8).
	SensitiveToolScore float64 `yaml:"sensitive_tool_score,omitempty"`
}

// Config holds the parsed aegis.config.yaml.
type Config struct {
	Version         int      `yaml:"version"`
	Policies        []Policy `yaml:"policies"`
	// DefaultDecision is returned when no policy matches.
	// Accepted values: "ALLOW" (default) or "DENY".
	// Set to "DENY" for an allowlist posture where only explicitly approved tools pass.
	DefaultDecision string  `yaml:"default_decision,omitempty"`
	Scoring         Scoring `yaml:"scoring,omitempty"`
}

// Policy is a single rule: when trigger matches, apply decision.
type Policy struct {
	Name     string      `yaml:"name"`
	Trigger  Trigger     `yaml:"trigger"`
	Decision string      `yaml:"decision"` // ALLOW | DENY | DEFER | MODIFY
	Reason   string      `yaml:"reason,omitempty"`
	// Notify is an optional webhook URL. When set, a JSON payload is POSTed to it
	// (best effort) whenever this policy fires — primarily used to alert a human
	// that a DEFER decision is awaiting approval.
	Notify   string      `yaml:"notify,omitempty"`
	// Modify is required when Decision is MODIFY. It describes how the tool's
	// input arguments are rewritten before execution.
	Modify   *ModifySpec `yaml:"modify,omitempty"`
}

// ModifySpec rewrites a tool call's input arguments before execution.
// Operations are applied in order: set, then redact, then remove.
type ModifySpec struct {
	// Set assigns top-level keys to fixed values (e.g. force a `limit`).
	Set map[string]any `yaml:"set,omitempty"`
	// Redact replaces the value of each named top-level key with "[redacted]".
	Redact []string `yaml:"redact,omitempty"`
	// Remove deletes each named top-level key.
	Remove []string `yaml:"remove,omitempty"`
}

// Apply returns a shallow copy of args with the spec's operations applied.
// The input map is never mutated. A nil spec returns args unchanged.
func (m *ModifySpec) Apply(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	if m == nil {
		return out
	}
	for k, v := range m.Set {
		for _, variant := range variants(out, k) {
			delete(out, variant)
		}
		out[k] = v
	}
	for _, k := range m.Redact {
		for _, variant := range variants(out, k) {
			out[variant] = "[redacted]"
		}
	}
	for _, k := range m.Remove {
		for _, variant := range variants(out, k) {
			delete(out, variant)
		}
	}
	return out
}

// variants returns the keys of args that match key in any letter case. Tools with
// a case-insensitive parser would otherwise accept an argument the policy missed.
func variants(args map[string]any, key string) []string {
	var out []string
	for k := range args {
		if strings.EqualFold(k, key) {
			out = append(out, k)
		}
	}
	return out
}

// Trigger defines the conditions that activate a policy.
type Trigger struct {
	Tool               []string   `yaml:"tool,omitempty"`
	ToolCallsPerMinute *Condition `yaml:"tool_calls_per_minute,omitempty"`
	SessionCostUSD     *Condition `yaml:"session_cost_usd,omitempty"`
	RiskScore          *Condition `yaml:"risk_score,omitempty"`
	TokenCount         *Condition `yaml:"token_count,omitempty"`
	ToolCallCount      *Condition `yaml:"tool_call_count,omitempty"`
}

// Condition is a numeric comparison (gt, gte, lt, lte).
type Condition struct {
	Gt  *float64 `yaml:"gt,omitempty"`
	Gte *float64 `yaml:"gte,omitempty"`
	Lt  *float64 `yaml:"lt,omitempty"`
	Lte *float64 `yaml:"lte,omitempty"`
}

// Matches reports whether val satisfies all non-nil comparisons.
func (c *Condition) Matches(val float64) bool {
	if c == nil {
		return false
	}
	if c.Gt != nil && !(val > *c.Gt) {
		return false
	}
	if c.Gte != nil && !(val >= *c.Gte) {
		return false
	}
	if c.Lt != nil && !(val < *c.Lt) {
		return false
	}
	if c.Lte != nil && !(val <= *c.Lte) {
		return false
	}
	return true
}

func (c *Condition) validate() error {
	if c == nil {
		return nil
	}
	set := false
	for _, v := range []*float64{c.Gt, c.Gte, c.Lt, c.Lte} {
		if v == nil {
			continue
		}
		if math.IsNaN(*v) {
			return errors.New("threshold must be a number")
		}
		set = true
	}
	if !set {
		return errors.New("must set at least one of gt, gte, lt, lte")
	}
	return nil
}

func (t Trigger) validate() error {
	if t.Tool != nil && len(t.Tool) == 0 {
		return errors.New("tool list is empty; omit it to match every tool")
	}
	for name, c := range map[string]*Condition{
		"tool_calls_per_minute": t.ToolCallsPerMinute,
		"session_cost_usd":      t.SessionCostUSD,
		"risk_score":            t.RiskScore,
		"token_count":           t.TokenCount,
		"tool_call_count":       t.ToolCallCount,
	} {
		if err := c.validate(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// Validate checks that Config contains only recognised values.
// Call this after LoadConfig to catch typos in policy files at startup.
func (cfg *Config) Validate() error {
	validDefault := map[string]bool{"": true, "ALLOW": true, "DENY": true}
	if !validDefault[cfg.DefaultDecision] {
		return fmt.Errorf("invalid default_decision %q: must be ALLOW or DENY", cfg.DefaultDecision)
	}
	s := cfg.Scoring.SensitiveToolScore
	if s != 0 && (s < 0 || s > 1) {
		return fmt.Errorf("scoring.sensitive_tool_score must be between 0.0 and 1.0, got %v", s)
	}
	validDecision := map[string]bool{"ALLOW": true, "DENY": true, "DEFER": true, "MODIFY": true}
	for i, p := range cfg.Policies {
		if p.Name == "" {
			return fmt.Errorf("policy[%d] has no name", i)
		}
		if err := p.Trigger.validate(); err != nil {
			return fmt.Errorf("policy %q: trigger: %w", p.Name, err)
		}
		if !validDecision[p.Decision] {
			return fmt.Errorf("policy %q: invalid decision %q (must be ALLOW, DENY, DEFER, or MODIFY)", p.Name, p.Decision)
		}
		if p.Decision == "MODIFY" && p.Modify == nil {
			return fmt.Errorf("policy %q: MODIFY decision requires a modify block", p.Name)
		}
		if p.Decision != "MODIFY" && p.Modify != nil {
			return fmt.Errorf("policy %q: modify block is only valid with a MODIFY decision", p.Name)
		}
		if p.Notify != "" {
			u, err := url.Parse(p.Notify)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("policy %q: notify must be a valid http or https URL, got %q", p.Name, p.Notify)
			}
		}
	}
	return nil
}

// LoadConfig reads the YAML config from path. A missing or empty file, an unknown
// field, or a blank trigger value is an error: each would otherwise weaken or
// disable enforcement without any sign of it.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config %s is empty", path)
		}
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config %s must contain a single YAML document", path)
	}
	if err := rejectBlankTriggers(data); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

// rejectBlankTriggers finds null trigger values, which decode the same as absent
// ones and would turn a narrow policy into one that matches every call.
func rejectBlankTriggers(data []byte) error {
	var raw struct {
		Policies []map[string]yaml.Node `yaml:"policies"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return err
	}
	for _, p := range raw.Policies {
		if trigger, ok := p["trigger"]; ok {
			if line := nullLine(&trigger); line != 0 {
				return fmt.Errorf("line %d: trigger value is blank", line)
			}
		}
	}
	return nil
}

func nullLine(n *yaml.Node) int {
	if n.Kind == yaml.AliasNode {
		return nullLine(n.Alias)
	}
	if n.Tag == "!!null" {
		return n.Line
	}
	for _, child := range n.Content {
		if line := nullLine(child); line != 0 {
			return line
		}
	}
	return 0
}

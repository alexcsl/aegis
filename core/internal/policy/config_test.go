package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func loadAndValidate(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "aegis.config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return cfg, cfg.Validate()
}

func TestMissingConfigIsRejected(t *testing.T) {
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("missing config loaded as an empty allow-all policy")
	}
}

func TestUnsafeConfigIsRejected(t *testing.T) {
	policyWith := func(trigger string) string {
		return "version: 1\npolicies:\n  - name: p\n    decision: ALLOW\n    trigger: " + trigger + "\n"
	}
	for name, body := range map[string]string{
		"empty file":           "",
		"comments only":        "# nothing\n",
		"misspelled default":   "version: 1\ndefault_decison: DENY\n",
		"misspelled trigger":   policyWith("{tools: [read]}"),
		"misspelled condition": policyWith("{risk_score: {greater: 0.5}}"),
		"null trigger":         policyWith(""),
		"null tool":            policyWith("{tool: }"),
		"empty tool list":      policyWith("{tool: []}"),
		"null condition":       policyWith("{risk_score: }"),
		"empty condition":      policyWith("{risk_score: {}}"),
		"null threshold":       policyWith("{risk_score: {gt: }}"),
		"nan threshold":        policyWith("{risk_score: {gt: .nan}}"),
		"second document":      "version: 1\n---\ndefault_decision: DENY\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadAndValidate(t, body); err == nil {
				t.Fatalf("accepted unsafe config:\n%s", body)
			}
		})
	}
}

func TestShippedConfigsLoad(t *testing.T) {
	paths, err := filepath.Glob("../../../policies/*/*.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no shipped policies found: %v", err)
	}
	for _, path := range append(paths, "../../../aegis.config.yaml") {
		cfg, err := LoadConfig(path)
		if err == nil {
			err = cfg.Validate()
		}
		if err != nil || len(cfg.Policies) == 0 {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestCatchAllAndNullModifyValueLoad(t *testing.T) {
	cfg, err := loadAndValidate(t, `
version: 1
policies:
  - name: clear
    trigger: {tool: [search]}
    decision: MODIFY
    modify: {set: {cursor: null}}
  - name: everything_else
    trigger: {}
    decision: DENY
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := NewEvaluator(cfg).Evaluate(EvalRequest{Tool: "anything"}).Action; got != "DENY" {
		t.Fatalf("catch-all decision = %s, want DENY", got)
	}
}

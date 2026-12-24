package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckPreviewsDecisions(t *testing.T) {
	var out strings.Builder
	if err := runCheck([]string{"--config", "../../../aegis.config.yaml", "delete_file", "read_file"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"4 policies, default ALLOW", "delete_file              DENY    sensitive_tool_block", "read_file                ALLOW   default"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output %q does not contain %q", out.String(), want)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("default_decison: DENY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCheck([]string{"--config", bad}, io.Discard); err == nil {
		t.Error("misspelled config passed check")
	}
}

func TestOperatorCommands(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aegis-Key") != "synthetic-operator" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid or missing api key"}`)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `[{"id":"d1","agent_id":"a","tool":"send_email","args":{"to":"\u001b[2Kops\u009b"}}]`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		got = r.URL.Path + " " + string(body)
		_, _ = io.WriteString(w, `{"id":"d1","status":"approved"}`)
	}))
	defer srv.Close()
	o := operator{url: srv.URL, key: "synthetic-operator", client: srv.Client()}

	var out strings.Builder
	if err := listDecisions(o, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "send_email") || strings.ContainsAny(out.String(), "\x1b\u009b") {
		t.Errorf("unsafe or incomplete listing: %q", out.String())
	}
	if err := resolveDecision(o, "d1", "approve", &out); err != nil {
		t.Fatal(err)
	}
	if want := `/v1/decisions/d1/resolve {"action":"approve"}`; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}
	if err := resolveDecision(o, "../sessions", "approve", io.Discard); err == nil {
		t.Error("accepted a decision id with a path separator")
	}
	o.key = "wrong"
	if err := listDecisions(o, io.Discard); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong key error = %v, want 401", err)
	}
}

package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/testdb"
)

// send posts body through a proxy and returns the response and what upstream received.
func send(t *testing.T, newProxy func(upstream string) (*Proxy, error), body string) (string, []string) {
	t.Helper()
	var received []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received = append(received, string(b))
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()
	p, err := newProxy(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.Header.Set("X-Aegis-Key", "synthetic-agent")
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, r)
	return w.Body.String(), received
}

// Go matches JSON keys case-insensitively and keeps the last duplicate. Upstreams
// may not, so a request they could read differently must never be forwarded.
func TestAmbiguousRequestsAreNotForwarded(t *testing.T) {
	db := testdb.New(t)
	cfg := &policy.Config{Policies: []policy.Policy{{Name: "block", Trigger: policy.Trigger{Tool: []string{"delete_file"}}, Decision: "DENY"}}}
	for name, body := range map[string]string{
		"method case variant":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping","params":{"name":"delete_file"}}`,
		"method only case variant": `{"jsonrpc":"2.0","id":1,"METHOD":"tools/call","params":{"name":"delete_file"}}`,
		"method duplicate":         `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping","params":{"name":"delete_file"}}`,
		"params case variant":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"},"Params":{"name":"read"}}`,
		"params unicode variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"},"param\u017f":{"name":"read"}}`,
		"name case variant":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file","Name":"read"}}`,
		"name duplicate":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file","name":"read"}}`,
		"arguments case variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{},"Arguments":{}}}`,
		"batch":                    `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"}}]`,
		"trailing second request":  `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp, received := send(t, func(u string) (*Proxy, error) {
				return NewProxy(Options{Upstream: u, APIKey: "synthetic-agent"}, db.Store, cfg)
			}, body)
			if len(received) != 0 {
				t.Fatalf("forwarded %s", received[0])
			}
			if !strings.Contains(resp, `"error"`) {
				t.Fatalf("response = %s, want an RPC error", resp)
			}
		})
	}
}

func TestModifyPreservesUnrelatedFields(t *testing.T) {
	db := testdb.New(t)
	cfg := &policy.Config{Policies: []policy.Policy{{Name: "cap", Decision: "MODIFY", Modify: &policy.ModifySpec{Set: map[string]any{"limit": 50}}}}}
	_, received := send(t, func(u string) (*Proxy, error) {
		return NewProxy(Options{Upstream: u, APIKey: "synthetic-agent"}, db.Store, cfg)
	},
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"search","_meta":{"progressToken":"p1"},"arguments":{"limit":900,"row":9007199254740993}}}`)
	if len(received) != 1 {
		t.Fatalf("forwarded %d requests, want 1", len(received))
	}
	var got struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Meta struct {
				ProgressToken string `json:"progressToken"`
			} `json:"_meta"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(received[0]), &got); err != nil {
		t.Fatal(err)
	}
	if string(got.ID) != "9007199254740993" || string(got.Params.Arguments["row"]) != "9007199254740993" {
		t.Errorf("large integers changed: %s", received[0])
	}
	if got.Params.Meta.ProgressToken != "p1" {
		t.Errorf("_meta was dropped: %s", received[0])
	}
	if string(got.Params.Arguments["limit"]) != "50" {
		t.Errorf("limit was not rewritten: %s", received[0])
	}
}

func TestOtherMethodsPassThroughUnchanged(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"c"}}`
	_, received := send(t, func(u string) (*Proxy, error) {
		return NewProxy(Options{Upstream: u, APIKey: "synthetic-agent"}, nil, &policy.Config{})
	}, body)
	if len(received) != 1 || received[0] != body {
		t.Fatalf("forwarded %q, want the original body", received)
	}
}

// Upstreams that honor charset=utf-7 would decode "+AG0-ethod" as "method".
func TestForwardNormalizesBodyEncodingHeaders(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer upstream.Close()
	p, err := NewProxy(Options{Upstream: upstream.URL, APIKey: "synthetic-agent"}, nil, &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"+AG0-ethod":"tools/call"}`))
	r.Header.Set("X-Aegis-Key", "synthetic-agent")
	r.Header.Set("Content-Type", "application/json; charset=utf-7")
	r.Header.Set("Content-Encoding", "identity")
	p.Handler().ServeHTTP(httptest.NewRecorder(), r)
	if ct := got.Values("Content-Type"); len(ct) != 1 || ct[0] != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if ce := got.Get("Content-Encoding"); ce != "" {
		t.Errorf("Content-Encoding = %q, want none", ce)
	}
}

func TestForwardedArgumentsMatchTheAuditTrail(t *testing.T) {
	db := testdb.New(t)
	_, received := send(t, func(u string) (*Proxy, error) {
		return NewProxy(Options{Upstream: u, APIKey: "synthetic-agent"}, db.Store, &policy.Config{})
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"safe","path":"other","in":{"a":1,"a":2}}}}`)
	want := `{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"in":{"a":2},"path":"other"},"name":"read"}}`
	if len(received) != 1 || received[0] != want {
		t.Fatalf("forwarded %q, want %q", received, want)
	}
}

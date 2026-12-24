package mcp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/testdb"
)

const readCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a","password":"synthetic"}}}`

func echoUpstream(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func post(p *Proxy, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/", strings.NewReader(readCall))
	r.Header.Set("X-Aegis-Key", "synthetic-agent")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, r)
	return w
}

func TestSessionLimitsBindWithoutAegisHeaders(t *testing.T) {
	db := testdb.New(t)
	limit := 1.0
	cfg := &policy.Config{Policies: []policy.Policy{{Name: "limit", Trigger: policy.Trigger{ToolCallCount: &policy.Condition{Gt: &limit}}, Decision: "DENY"}}}
	p, err := NewProxy(Options{Upstream: echoUpstream(t), APIKey: "synthetic-agent"}, db.Store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		headers map[string]string
		denied  bool
	}{
		{nil, false},
		{nil, true},
		{map[string]string{"Mcp-Session-Id": "one"}, false},
		{map[string]string{"Mcp-Session-Id": "one"}, true},
		{map[string]string{"Mcp-Session-Id": "two"}, false},
		{map[string]string{"X-Agent-ID": "other", "Mcp-Session-Id": "one"}, false},
	} {
		body := post(p, tc.headers).Body.String()
		if got := strings.Contains(body, "denied by policy"); got != tc.denied {
			t.Errorf("headers %v denied = %v, want %v: %s", tc.headers, got, tc.denied, body)
		}
	}
}

func TestCallsAreTracedWithRedactedArguments(t *testing.T) {
	db := testdb.New(t)
	p, err := NewProxy(Options{Upstream: echoUpstream(t), APIKey: "synthetic-agent"}, db.Store, &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	post(p, map[string]string{"X-Session-ID": "s"})
	traces, err := db.Store.GetTraces(context.Background(), "s", 10, 0)
	if err != nil || len(traces) != 1 {
		t.Fatalf("traces = %+v, %v; want 1", traces, err)
	}
	if in := traces[0].Input; traces[0].Decision != "ALLOW" || in["path"] != "a" || in["password"] != "[redacted]" {
		t.Errorf("trace = %+v", traces[0])
	}
}

func TestProxyRateLimitsFailedAuth(t *testing.T) {
	p, err := NewProxy(Options{Upstream: "http://127.0.0.1:1", APIKey: "synthetic-agent"}, nil, &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := p.Handler()
	for i, want := range []int{401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 429} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(readCall))
		r.Header.Set("X-Aegis-Key", "wrong")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("attempt %d = %d, want %d", i, w.Code, want)
		}
	}
}

func TestForwardingBoundary(t *testing.T) {
	var path string
	var header http.Header
	var elsewhere bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere = true }))
	defer other.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, header = r.URL.Path, r.Header.Clone()
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	p, err := NewProxy(Options{Upstream: upstream.URL + "/mcp", APIKey: "synthetic-agent"}, nil, &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	for k, v := range map[string]string{"X-Aegis-Key": "synthetic-agent", "Authorization": "x", "Cookie": "x", "Connection": "Upgrade", "Upgrade": "websocket"} {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, r)
	if path != "/mcp" {
		t.Errorf("upstream path = %q, want /mcp", path)
	}
	for _, h := range []string{"X-Aegis-Key", "Authorization", "Cookie", "Connection", "Upgrade"} {
		if v := header.Get(h); v != "" {
			t.Errorf("forwarded %s = %q", h, v)
		}
	}
	if elsewhere || w.Code != http.StatusTemporaryRedirect {
		t.Errorf("followed redirect = %v, status = %d", elsewhere, w.Code)
	}
}

func TestInvalidUpstreamIsRejected(t *testing.T) {
	for _, u := range []string{"", "localhost:3000", "ftp://host", "http://"} {
		if _, err := NewProxy(Options{Upstream: u, APIKey: "k"}, nil, &policy.Config{}); err == nil {
			t.Errorf("accepted upstream %q", u)
		}
	}
}

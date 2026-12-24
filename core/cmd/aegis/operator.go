package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/gate"
	"github.com/aegis-ai/aegis/internal/store"
)

// runCheck validates a config and prints the decision each named tool would get as
// the first call of a session.
func runCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	path := fs.String("config", "aegis.config.yaml", "path to policy config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	def := cfg.DefaultDecision
	if def == "" {
		def = "ALLOW"
	}
	fmt.Fprintf(out, "%s is valid: %d policies, default %s\n", *path, len(cfg.Policies), def)
	for _, tool := range fs.Args() {
		res := gate.Preview(cfg, tool)
		name := res.Policy
		if name == "" {
			name = "default"
		}
		fmt.Fprintf(out, "%-24s %-7s %s\n", tool, res.Action, name)
	}
	return nil
}

type operator struct {
	url, key string
	client   *http.Client
}

func operatorFromEnv() operator {
	return operator{
		url:    strings.TrimRight(envOr("AEGIS_URL", "http://localhost:8080"), "/"),
		key:    os.Getenv("AEGIS_ADMIN_KEY"),
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (o operator) call(method, path string, body []byte, into any) error {
	if o.key == "" {
		return errors.New("AEGIS_ADMIN_KEY is required")
	}
	req, err := http.NewRequest(method, o.url+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Aegis-Key", o.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(data, &e)
		return fmt.Errorf("%s: %q", resp.Status, e.Error)
	}
	return json.Unmarshal(data, into)
}

func listDecisions(o operator, out io.Writer) error {
	var pending []store.PendingDecision
	if err := o.call(http.MethodGet, "/v1/decisions", nil, &pending); err != nil {
		return err
	}
	if len(pending) == 0 {
		fmt.Fprintln(out, "no calls are waiting for approval")
	}
	for _, d := range pending {
		args, err := json.Marshal(d.Args)
		if err != nil {
			return err
		}
		// Quoted as ASCII because agents control the arguments, and terminal escape
		// sequences could disguise the call that the operator approves.
		fmt.Fprintf(out, "%s\n  agent %s  tool %s  policy %+q  at %s\n  args %+q\n",
			d.ID, d.AgentID, d.Tool, d.Policy, d.CreatedAt.Format(time.RFC3339), args)
	}
	return nil
}

func resolveDecision(o operator, id, action string, out io.Writer) error {
	if err := gate.ValidateID(id); err != nil {
		return fmt.Errorf("decision id %w", err)
	}
	body, err := json.Marshal(map[string]string{"action": action})
	if err != nil {
		return err
	}
	var res struct{ ID, Status string }
	if err := o.call(http.MethodPost, "/v1/decisions/"+url.PathEscape(id)+"/resolve", body, &res); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s %s\n", res.ID, res.Status)
	return nil
}

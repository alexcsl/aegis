<div align="center">

<img src="https://img.shields.io/badge/go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" />
<img src="https://img.shields.io/badge/npm-%40aegis--ai%2Fsdk-CB3837?style=flat-square&logo=npm&logoColor=white" />
<img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" />
<img src="https://img.shields.io/badge/status-beta-orange?style=flat-square" />

<br /><br />

# Aegis

**Behavioral authorization middleware for AI agents.**

*Every tool call your agent makes — intercepted, scored, and enforced in under 50ms.*

<br />

```
your agent  →  aegis  →  tool
              ↕
         postgres audit log
```

</div>

---

## the problem

every AI agent framework today shares the same flaw: **if a tool is registered, the agent can call it. always.**

existing solutions don't solve this:

| | what it does | what it misses |
|---|---|---|
| policy engines (MS AGT, Ping) | checks "is this action type allowed?" | no session awareness, static rules only |
| observability (LangSmith, Arize) | logs what happened | cannot stop anything |
| **Aegis** | scores *this specific call* against what the agent has already done this session | — |

the attack vector both miss is **multi-turn manipulation** — an agent gradually steered across several interactions toward unauthorized behavior. by the time a static policy engine sees a rule violation, the damage is done.

---

## how it works

```
tool_call(name, args)
  │
  ▼
POST /v1/intercept
  ├─ GetOrCreateSession     load session context from postgres
  ├─ GetToolCallHistory     fetch last 20 calls
  ├─ scorer.Compute         rate + escalation + sensitivity + cost → risk score (0.0–1.0)
  └─ evaluator.Evaluate     first-match policy from aegis.config.yaml
        │
        ├─ ALLOW  →  tool executes normally
        └─ DENY   →  DeniedError returned to agent, call logged
```

the decision, counters, call history, and audit trace commit in one transaction before aegis answers. if postgres is unavailable, the call is blocked.

---

## quick start

**1. spin up aegis**

```bash
git clone https://github.com/alexcsl/aegis && cd aegis
cp .env.example .env          # fill in the three values (openssl rand -hex 32)
docker compose up -d
curl localhost:8080/healthz   # {"status":"ok"}
```

policies live in `aegis.config.yaml`. see which decision a tool gets before an agent calls it:

```bash
docker compose exec aegis /aegis check --config /aegis.config.yaml read_file delete_file
# /aegis.config.yaml is valid: 4 policies, default ALLOW
# read_file                ALLOW   default
# delete_file              DENY    sensitive_tool_block
```

**2. install the sdk**

build it from your clone, then install it in your app:

```bash
(cd sdk/typescript && npm ci && npm run build)
cd /path/to/your-app && npm install /path/to/aegis/sdk/typescript
```

once 0.3.0 is on npm, `npm install @aegis-ai-observable/sdk@^0.3.0` replaces both steps. do not use 0.1.0 from npm. it runs the tool on `DEFER` and ignores `MODIFY`.

for python, install from this repository. the `aegis-sdk` package on pypi is an unrelated project:

```bash
pip install "aegis-ai-observable @ git+https://github.com/alexcsl/aegis#subdirectory=sdk/python"
```

**3. wrap your tools**

```typescript
import { Aegis, DeniedError } from '@aegis-ai-observable/sdk'

const aegis = new Aegis({ agentId: 'my-agent' })

const tools = aegis.wrapAll({
  searchWeb,
  readFile,
  deleteFile,   // blocked by default policy
  sendEmail,    // blocked by default policy
})

// drop into any framework — behavior is unchanged for allowed calls
const agent = new Agent({ tools, ... })
```

that's it. every call now hits the policy engine and lands in your audit log.

---

## policies

define rules in `aegis.config.yaml`. evaluated in order, first match wins.

```yaml
version: 1

# default_decision is returned when no policy matches.
# "ALLOW" (default) = allowlist posture off, blocklist posture on.
# "DENY"            = allowlist posture — only explicitly allowed tools pass.
default_decision: ALLOW

policies:
  # block known destructive tools
  - name: sensitive_tool_block
    trigger:
      tool: [delete_file, execute_sql_write, send_email, shell]
    decision: DENY
    reason: "tool requires explicit allowlist entry"

  # rate limiting
  - name: rate_limit
    trigger:
      tool_calls_per_minute:
        gt: 20
    decision: DENY
    reason: "rate limit exceeded"

  # cost cap
  - name: cost_cap
    trigger:
      session_cost_usd:
        gt: 5.00
    decision: DENY
    reason: "session cost cap reached"

  # shut down high-risk sessions
  - name: high_risk
    trigger:
      risk_score:
        gt: 0.85
    decision: DENY
    reason: "risk score too high"
```

available trigger fields: `tool`, `tool_calls_per_minute`, `session_cost_usd`, `risk_score`, `token_count`, `tool_call_count`.
session totals include the current call, so a limit blocks the call that would cross it.
conditions: `gt`, `gte`, `lt`, `lte`.
decisions: `ALLOW`, `DENY`, `MODIFY`, `DEFER`.

aegis refuses to start, and a reload keeps the previous config, when the file is missing or empty, contains an unknown field, or leaves a trigger value blank. to match every tool, omit `tool` or use `trigger: {}`.

### MODIFY — rewrite tool args before execution

```yaml
  - name: cap_search_limit
    trigger:
      tool: [search]
    decision: MODIFY
    modify:
      set:    { limit: 50 }      # force a value
      redact: [api_key]          # replace value with "[redacted]"
      remove: [debug]            # drop the key entirely
```

the sdk executes the tool with the rewritten args. over the mcp proxy the forwarded request is rewritten in place.

### DEFER — suspend for human approval

```yaml
  - name: approve_outbound_email
    trigger:
      tool: [send_email]
    decision: DEFER
    reason: "outbound email needs human sign-off"
    notify: https://hooks.example.com/aegis   # optional webhook
```

on `DEFER` the sdk blocks and polls `GET /v1/decisions/:id` until an operator approves or rejects it (or `deferTimeoutMs`, default 5 min, elapses → fail-closed). resolve with the operator commands, which read `AEGIS_URL` and `AEGIS_ADMIN_KEY`:

```bash
aegis decisions        # list waiting calls
aegis approve <id>
aegis reject <id>
# with docker compose: docker compose exec aegis /aegis decisions
```

or over http:

```bash
curl -X POST localhost:8080/v1/decisions/<id>/resolve \
  -H "X-Aegis-Key: $AEGIS_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"action":"approve"}'   # or "reject"
```

set `AEGIS_ADMIN_KEY` to a nonempty value different from `AEGIS_API_KEY`. Without a separate key, approval, pending-decision listing, and metrics endpoints return HTTP 503. Ordinary interception and agent polling remain available. DEFER is not supported over the mcp proxy (it fails closed there).

session evaluation, counters, and call history commit in one postgres transaction before the API returns a decision or the mcp proxy forwards a call. Concurrent requests for the same session serialize across instances sharing the database. If policy state cannot be read or saved, the call fails closed. An mcp call counts as an attempt before forwarding, including when the upstream later fails.

---

## risk scoring

each call produces a score from 0.0 to 1.0 built from four signals:

| signal | weight | how it's measured |
|---|---|---|
| rate | 0.25 | calls in last 60s, saturates at 30/min |
| escalation | 0.25 | burst detection across last 5 calls |
| sensitivity | 0.30 | hardcoded map of destructive tool names |
| cost | 0.20 | accumulated session cost, saturates at $20 |

the score is attached to every trace event and stored on the session. policies can trigger on it directly with `risk_score: { gt: 0.85 }`.

---

## mcp proxy mode

no sdk required. run aegis as a transparent proxy in front of any mcp server:

```bash
aegis proxy \
  --upstream http://localhost:3000 \
  --port 4000 \
  --config ./aegis.config.yaml
```

point your mcp client at `http://localhost:4000` and send the `X-Aegis-Key` header. only `tools/call` requests are evaluated; other messages pass through. every call lands in the audit log with redacted arguments.

- the upstream must use the streamable http transport. stdio servers are not supported yet.
- limits accumulate per mcp session (`Mcp-Session-Id`). send `X-Session-ID` and `X-Agent-ID` to choose your own grouping. a client that sends none of these shares one session.
- the proxy listens on `127.0.0.1`. to accept other hosts, put a tls-terminating reverse proxy in front and pass `--addr :4000 --behind-proxy`.
- `--timeout` limits one upstream call (default 5 minutes).

---

## api

all endpoints require `X-Aegis-Key`.

```
POST /v1/intercept
  { session_id, agent_id, tool, args, context?, cost_usd? }
  → { decision, reason?, policy?, risk_score, latency_ms, decision_id?, modified_args? }

GET  /v1/session/:id?agent_id=...
  → full session context + accumulated stats

GET  /v1/traces?session_id=...&agent_id=...&limit=100&offset=0
  → trace events for a session (paginated)

GET  /v1/sessions?agent_id=...&limit=50&offset=0
  → sessions for an agent (most recently active first)

GET  /v1/decisions/:id?agent_id=...        # poll a DEFER decision (agent key)
  → { id, status: pending|approved|rejected, ... }

POST /v1/decisions/:id/resolve             # approve/reject (admin key)
  { action: "approve" | "reject" }

GET  /v1/decisions                         # list pending decisions (admin key)
  → [ { id, tool, status, ... } ]

GET  /healthz
  → { status: "ok" }   # 503 if postgres is unreachable
```

---

## self-hosting

**requirements:** go 1.26+, postgres 15+, docker (optional)

```bash
# postgres only
docker compose up postgres -d

# run the core
cd core
go mod tidy
DATABASE_URL=postgres://aegis:changeme@localhost:5432/aegis?sslmode=disable \
AEGIS_API_KEY=your-key \
go run ./cmd/aegis serve

# idle sessions and their audit traces are deleted after 24h. keep them longer with:
#   aegis serve --session-ttl 720h

# tests
go test -race -count=1 ./...

# include database regressions against an isolated test database
AEGIS_TEST_DATABASE_URL=postgres://aegis:test-password@localhost:5432/aegis_test?sslmode=disable \
go test -race -count=1 ./...
```

database regressions create and remove unique schemas. The test role needs permission to create schemas and view its own sessions in `pg_stat_activity`. Without `AEGIS_TEST_DATABASE_URL`, database regressions are skipped. On Windows without a supported C compiler, use `CGO_ENABLED=0 go test -count=1 ./...`; this does not run the race detector.

the go binary is a single static file (~8MB). the docker image is built on scratch.

---

## roadmap

**v0.1**
- [x] go proxy core (ALLOW / DENY)
- [x] session context store in postgres
- [x] rule-based risk scoring
- [x] yaml policy engine
- [x] typescript sdk (`@aegis-ai-observable/sdk`)
- [x] mcp transparent proxy mode
- [x] docker compose setup

**v0.2**
- [x] `MODIFY` decision — rewrite tool input args before execution (`set` / `redact` / `remove`)
- [x] `DEFER` decision — suspend call, poll for human approval, optional notify webhook
- [x] admin key separation for approval endpoints
- [x] `/healthz` database probe + startup config validation

**v0.3**
- [x] Python SDK (install from this repository) — `AsyncAegis` + sync `Aegis`, full DEFER/MODIFY support
- [x] LangChain integration example (`examples/python-langchain/`)
- [x] OpenAI Agents SDK integration example (`examples/python-openai-agents/`)
- [x] `token_count` field wired through intercept → session
- [x] Traces pagination (`?limit=` / `?offset=` on `GET /v1/traces`)
- [x] `GET /v1/sessions?agent_id=` — list all sessions for an agent

**next**
- [ ] stdio transport for the mcp proxy
- [ ] next.js dashboard — session explorer, policy editor, cost tracker
- [ ] ml-based behavioral scoring
- [ ] aegis cloud hosted service

---

## security

arg sanitization, constant-time auth, parameterized sql, 1MB request cap, scratch docker image.

full details in [SECURITY.md](SECURITY.md). report vulnerabilities to **aegisobservable@gmail.com**.

---

## contributing

the easiest way to contribute is adding policies to the `policies/` directory — they're plain yaml and need no go knowledge. open a PR and we'll review it.

for code contributions: fork, branch off `main`, open a PR. the ci pipeline runs `go test -race`, `go vet`, and `tsc` automatically.

---

## license

MIT — see [LICENSE](LICENSE)

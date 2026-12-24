# changelog

## v0.6.0 (2026-12-24)

Includes TypeScript SDK 0.3.0 and Python SDK 0.4.0.

### security

- **MCP proxy policy bypass:** Go matches JSON keys case-insensitively and keeps the last duplicate, so a request such as `{"method":"tools/call","Method":"ping",...}` was forwarded without policy evaluation while a case-sensitive upstream still ran the tool. Duplicate fields and case variants of known fields are now rejected. The proxy also stops a client from choosing the charset or encoding the upstream uses to decode the body.
- **Policy config fails closed:** A missing or empty `aegis.config.yaml` used to load as an empty policy that allowed every call. Misspelled fields were ignored, and a blank trigger value matched every call. All of these are now startup errors, and a `SIGHUP` reload keeps the previous config.
- **Auth rate limit evasion:** With `--behind-proxy`, the limiter used the first `X-Forwarded-For` entry, which the client controls. It now uses the last entry, appended by the reverse proxy.
- **MCP `MODIFY` fails closed:** The original arguments were forwarded if the rewritten request could not be encoded. The call is now rejected. `MODIFY` also covers case variants of the argument names it governs, over MCP and the API.
- **Weak key warning no longer logs the key.**
- **Patched toolchain and dependencies:** Go 1.26.12 and pgx 5.13.0.

- **MCP proxy hardening:** Failed authentication is rate limited and returns HTTP 401 or 429. The proxy listens on `127.0.0.1` by default, does not follow upstream redirects, and does not forward connection upgrades.
- **MCP session limits:** A client without `X-Session-ID` got a new session for every call, so rate and count limits never applied. The session now comes from `Mcp-Session-Id` and the agent.
- **Cost cap:** `session_cost_usd` now includes the current call. One expensive call could previously pass any cap.
- **Docker:** The container runs as an unprivileged user with a read-only filesystem and no capabilities, and Compose publishes port 8080 on loopback only.

- **SDK `failOpen`:** It ran the tool on any error, including an HTTP 400 that an agent can cause with crafted arguments. It now applies only when no connection to the core can be opened.
- **SDK `MODIFY`:** A response without `modified_args` ran the tool with the original arguments. It is now blocked.
- **`MODIFY` that leaves no arguments:** The core omitted an empty `modified_args`, so SDKs ran the tool with the arguments the policy had removed. The core now sends an empty object.
- **SDK argument changes:** A tool could run with arguments that changed while a `DEFER` waited for approval. The SDKs now block a call whose arguments differ from the ones the policy evaluated.
- **Python argument visibility:** The SDK could send a policy an incomplete view of the arguments, for example when a tool had no readable signature. It now blocks such calls.
- **Python package name:** The docs told users to run `pip install aegis-sdk`, which installs an unrelated project. The package is now `aegis-ai-observable`, installed from this repository.

### features

- SDK tools can report cost and tokens (`costUsd` and `tokenCount`, or `cost_usd` and `token_count` in Python). Before this, SDK users could not make cost and token policies apply.
- TypeScript `wrap` keeps extra tool fields such as `parameters`.
- `aegis check` validates a policy file and previews the decision for each tool you name.
- `aegis decisions`, `aegis approve`, and `aegis reject` handle deferred calls from the command line.
- MCP calls are written to the audit log with redacted arguments, as API calls are.
- The MCP proxy streams responses as they arrive. `--timeout` replaces the fixed 30 second limit.

### fixes

- TypeScript: `new Aegis()` without a `sessionId` no longer crashes on Node 18.
- Python: `MODIFY` works for tools with positional-only and `*args` parameters.
- Python: an explicit `url` now overrides `AEGIS_URL`, and policies see `**kwargs` arguments by name.
- MCP `MODIFY` keeps `_meta` and other `params` fields, and no longer rounds large integers.
- `aegis serve` and `aegis proxy` can start at the same time on a new database. One of them could previously exit with a duplicate key error during migration.

### upgrade notes

- To reach `aegis proxy` from another host, pass `--addr :4000 --behind-proxy`.
- To reach the Compose deployment from another host, put a reverse proxy in front of it.
- Building from source needs Go 1.26 or later.
- `aegis` no longer starts without a valid config file. Fix any field it reports as unknown.

---

## v0.5.0 (2026-06-18)

### features

- **Configurable sensitive tools:** The sensitivity scorer signal is no longer hardcoded. Add a `scoring:` block to `aegis.config.yaml` to define your own list of high-risk tools and optionally override the signal score (default 0.8). When `scoring.sensitive_tools` is empty, the built-in defaults are used — fully backwards-compatible.
  ```yaml
  scoring:
    sensitive_tools:
      - execute_sql
      - delete_file
      - my_custom_tool
    sensitive_tool_score: 0.8
  ```
- **New policy triggers — `token_count` and `tool_call_count`:** Both counters have been tracked in the DB since v0.1 but could not trigger policies. They can now be used in any trigger block just like `session_cost_usd`.
  ```yaml
  - name: cap-token-budget
    trigger:
      token_count:
        gt: 500000
    decision: DENY
    reason: session token budget exceeded
  ```
- **`GET /v1/metrics` endpoint (admin-authed):** Returns aggregated statistics for a configurable time window (`?hours=N`, default 24, max 168). Fields: `active_sessions`, `total_decisions`, `decisions` (breakdown by type), `avg_risk_score`, `top_tools` (top 10 by call count), `top_policies` (top 10 triggered policies). Useful for monitoring and alerting without direct DB access.
- **SIGHUP config hot-reload:** Send `SIGHUP` to a running `aegis serve` or `aegis proxy` process to reload `aegis.config.yaml` without downtime. The new config is validated before swapping — if it is invalid, the old config stays active and an error is logged. The evaluator and scoring config are replaced atomically using `sync/atomic.Pointer`.
- **Webhook retry with exponential backoff:** `fireWebhook` (called on DEFER) now retries up to 3 times on network errors or 5xx responses, with 1s / 2s / 4s backoff. 4xx responses are not retried (operator misconfiguration). Failures after 3 attempts are logged at `slog.Error`.

### improvements

- `mcp.NewProxy` now accepts `*policy.Config` instead of `*policy.Evaluator`, matching `proxy.NewServer` and enabling config hot-reload on the MCP proxy.
- `scorer.DefaultSensitiveTools` is now an exported variable, accessible for inspection and testing.
- 6 new tests: configurable sensitivity signal (custom set, custom score, fallback), `token_count` trigger (with session, nil session), `tool_call_count` trigger (with session, nil session).

---

## v0.4.0 (2026-06-06)

### security

- **Tool name validation:** `req.Tool` in `POST /v1/intercept` is now passed through `validateID`. Previously a tool name with newlines or control chars could inject into structured logs and slog output. Returns HTTP 400 on invalid names.
- **MCP proxy session injection fix:** `handleRPC` in the MCP proxy now checks `sess.AgentID != agentID` after `GetOrCreateSession` and returns a JSON-RPC error. Previously any MCP client could read and pollute another agent's session by supplying a known session ID — the same IDOR that was fixed in the HTTP intercept handler in v0.1.2 was still present in the MCP proxy.
- **MCP proxy header validation:** `X-Session-ID` and `X-Agent-ID` values supplied by MCP clients are now validated with the same `isValidID` pattern used for HTTP IDs. Invalid chars return a JSON-RPC 400 error before any DB access.
- **Tool name validated in MCP proxy:** `params.Name` (the MCP tool name) is now validated before use.
- **Negative `cost_usd` / `token_count` rejected:** A negative `cost_usd` could decrement the session cost counter and bypass cost-cap policies. Both fields now return HTTP 400 if negative.
- **`context` field capped and sanitised:** The free-text `context`/`initial_intent` field is capped at 1 024 chars and stripped of ASCII control characters (< 0x20 except tab and newline) to prevent log injection.
- **Content-Type enforcement:** `POST /v1/intercept` and `POST /v1/decisions/:id/resolve` now require `Content-Type: application/json`. Other content types return HTTP 415. Prevents silent zero-value decoding from unexpected body formats.
- **Path param validation on decision endpoints:** `id` from `GET /v1/decisions/:id` and `POST /v1/decisions/:id/resolve` is validated with `validateID` before any DB query.
- **`notify` URL validated at startup:** `config.Validate()` now rejects notify webhook URLs that are not valid `http://` or `https://` URLs with a non-empty host, catching misconfigurations before any traffic flows.
- **MCP proxy server hardened:** `IdleTimeout: 120s` and `MaxHeaderBytes: 64KB` added to the MCP proxy `http.Server`, matching the intercept API server.
- **Structured security audit logging:** DENY and DEFER decisions now emit a `slog.Warn("aegis security event", ...)` log line with `event`, `session`, `agent`, `tool`, `policy`, `reason`, and `risk_score` fields, making policy violations visible in log aggregators without requiring DB queries.

### sdk

- `AEGIS_ADMIN_KEY` is now wired into `docker-compose.yml` (optional, falls back to `AEGIS_API_KEY` with a startup warning).
- TypeScript `InterceptRequest` now includes `token_count?: number`.

---

## v0.3.0 (2026-06-05)

### features

- **Python SDK (`aegis-sdk` 0.3.0):** full parity with the TypeScript SDK.
  - `AsyncAegis` for async code (OpenAI Agents SDK, asyncio-based frameworks).
  - `Aegis` for sync code (LangChain sync tools, scripts) — uses a dedicated background event loop so it is safe to call from inside an existing async event loop.
  - Decorator-style `@aegis.wrap` and bulk `wrap_all()`.
  - ALLOW, DENY, MODIFY (executes with `modified_args`), DEFER (polls until approved/rejected/timeout).
  - `fail_open`, `defer_poll_interval`, `defer_timeout` config.
  - Context manager support (`async with AsyncAegis(...)` / `with Aegis(...)`).
  - 18 pytest tests covering all code paths.
- **LangChain integration example** (`examples/python-langchain/`) — wraps LangChain `@tool` functions with `@aegis.wrap`.
- **OpenAI Agents SDK integration example** (`examples/python-openai-agents/`) — wraps `@function_tool` callables with `@aegis.wrap` using `AsyncAegis`.
- **`token_count` wired through:** add `token_count` to `POST /v1/intercept` and it accumulates on `session.token_count`.
- **Traces pagination:** `GET /v1/traces` now accepts `?limit=` (default 100, max 500) and `?offset=` for cursor-free pagination.
- **Sessions listing:** `GET /v1/sessions?agent_id=...` returns the most recently active sessions for an agent (paginated).

### improvements

- Dead code removed: `core/internal/util/calls.go` was an empty stub package.
- CI now runs the Python SDK test suite on every push/PR.

---

## v0.2.0 (2026-06-03)

### features

- **`MODIFY` decision:** a policy can now rewrite a tool's input arguments before execution via a `modify:` block with `set` (force a value), `redact` (replace a value with `[redacted]`), and `remove` (drop a key). The intercept API echoes the rewritten args back as `modified_args`; the TypeScript SDK executes the tool with them. The MCP proxy rewrites the forwarded request in place.
- **`DEFER` decision:** a policy can suspend a tool call for human approval. The call is persisted to a new `pending_decisions` table and the SDK blocks, polling `GET /v1/decisions/:id` until an operator approves or rejects it (or `deferTimeoutMs`, default 5 min, elapses → fail-closed). New endpoints:
  - `GET /v1/decisions/:id?agent_id=...` — agent polls its own decision (ownership-checked).
  - `POST /v1/decisions/:id/resolve` — operator approves/rejects (admin-authed).
  - `GET /v1/decisions` — operator lists pending decisions (admin-authed).
- **`notify` webhook:** the previously-unused policy `notify:` field now fires a best-effort JSON webhook when a `DEFER` decision is created, so a human can be alerted. The URL comes from operator config (not user input).

### security

- **Admin key separation:** `AEGIS_ADMIN_KEY` / `--admin-key` guards the DEFER resolve and list endpoints. Without it they fall back to `AEGIS_API_KEY` — the key agents hold — which would let an agent approve its own deferred calls. aegis logs a warning at startup when no admin key is set.
- **MODIFY/DEFER are no longer silent passes:** unimplemented decision handling was removed; both are now first-class. Over the MCP proxy, `DEFER` fails closed (there is no polling channel).

### sdk (`@aegis-ai-observable/sdk` 0.2.0)

- Handles `MODIFY` (executes with `modified_args`) and `DEFER` (polls for approval).
- New config: `deferPollIntervalMs` (default 2000) and `deferTimeoutMs` (default 300000).
- New exported types: `DecisionStatus`, `PendingDecision`.

### notes

- MODIFY rewrites tool *input* args, not tool output.
- The README roadmap framed MODIFY as output sanitization; the shipped behavior is input-arg rewriting, which fits the pre-execution intercept model.

---

## v0.1.2 (2026-06-03)

### security

- **Session injection fix:** `POST /v1/intercept` now rejects requests where the supplied `agent_id` does not match the owner of the existing session. Previously any agent could append tool calls to another agent's session (IDOR / cross-agent session poisoning).
- **X-Forwarded-For gate:** `X-Forwarded-For` is now only trusted for IP extraction when `--behind-proxy` is set. Without it, `RemoteAddr` is used directly, preventing forged XFF headers from bypassing the auth-failure rate limiter.
- **ipLimiter size cap:** the auth-failure limiter map is now capped at 10,000 entries to prevent unbounded memory growth under a flood of distinct IPs.

### bugs

- **Docker Compose startup failure:** `docker-compose.yml` now passes `--behind-proxy` so the aegis service does not immediately exit when bound to a non-loopback address inside the container.
- **CI branch mismatch:** CI workflow now triggers on pushes to `master` (was `main`, so CI never ran on the default branch).
- **MCP proxy query string dropped:** `forward()` in the MCP proxy now copies `r.URL.RawQuery` to the upstream request URL. Previously query parameters were silently dropped.
- **Dead policy in `rate-limit.yaml`:** `rate_limit_relaxed` could never fire because `rate_limit_strict` always matched first. The file now documents the two options as mutually exclusive alternatives with the second one commented out.

### improvements

- **Config validation at startup:** `Config.Validate()` is called after loading `aegis.config.yaml`. Typos in `decision:` or `default_decision:` values now cause a fatal error at startup rather than silently allowing everything.
- **Healthz probes database:** `GET /healthz` on both the intercept server and MCP proxy now pings Postgres. Returns HTTP 503 when the database is unreachable instead of always returning `ok`.
- **Fail-closed for unimplemented decisions:** the TypeScript SDK now treats `DEFER` and `MODIFY` responses as `DENY` (fail-closed) instead of silently passing through as `ALLOW`. These decision types are not yet implemented server-side.

---

## v0.1.1 (2026-06-03)

### security

- **Auth timing fix:** `X-Aegis-Key` is now SHA-256 hashed before `ConstantTimeCompare` on both the proxy server and MCP proxy. The previous comparison leaked key length via timing — this is now length-invariant.
- **Auth rate limiting:** IPs that produce more than 10 failed authentication attempts per minute are blocked for the remainder of that window. Resets on a successful auth.
- **Startup key strength check:** aegis warns at startup if `AEGIS_API_KEY` is shorter than 32 characters or matches a known insecure default (`dev-key`, `changeme`, etc.).
- **TLS gate:** the `serve` command refuses to bind on a non-loopback address unless `--behind-proxy` is set. Prevents accidentally exposing plain HTTP to the network.
- **Expanded arg sanitization:** sensitive key fragments now include `bearer`, `cookie`, `session`, `apikey`, `api_key`, `pwd`, `passwd`, `pin`, `otp`, `signature`, `jwt`. Value-level scrubbing added for AWS access keys (`AKIA...`), JWTs (`eyJ...`), and PEM private-key headers.
- **ID validation:** `session_id` and `agent_id` are now validated to `[A-Za-z0-9_\-.]` (max 128 chars) before any DB work, preventing log poisoning.
- **MCP proxy hop headers:** `Authorization` and `Cookie` are now stripped from requests forwarded to the upstream MCP server.
- **`default_decision` config option:** add `default_decision: DENY` to `aegis.config.yaml` to enable an allowlist posture where unmatched tools are blocked by default.

### sdk (`@aegis-ai-observable/sdk`)

- **`failOpen` option:** set `failOpen: true` to allow tool calls through when the Aegis core is unreachable. Default is `false` (fail-closed). Never use `failOpen: true` in production.
- **Error message on network failure:** fail-closed network errors now produce a clear message identifying the tool name and the original error.
- Added `repository`, `bugs`, `homepage` fields to `package.json` so the npm page is populated.
- Added `README.md` for npm page.

### docs

- `README.md`: quick-start now includes the `aegis.config.yaml` copy step and the `openssl rand -hex 32` key hint.
- `README.md`: documents `default_decision` in the policies example.
- `docs/hn-post.md`: corrected npm package name to `@aegis-ai-observable/sdk`.
- `SECURITY.md`: rewritten with updated auth model, id validation, expanded sanitization, hop headers, and a production checklist.
- `.env.example`: added `openssl rand -hex 32` generation hint.

---

## v0.1.0 (2026-05-01)

First public release.

- Go proxy core (`aegis serve`, `aegis proxy`)
- Session context store in Postgres
- ALLOW / DENY enforcement
- Rule-based risk scoring (rate, escalation, sensitivity, cost signals)
- YAML policy engine
- TypeScript SDK (`@aegis-ai-observable/sdk`)
- MCP transparent proxy mode
- Docker Compose setup

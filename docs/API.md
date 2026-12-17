# Interfaces

Three services talk over HTTP/JSON. This file is the contract; code and tests follow it.

```
agent / app ──► gateway :8080 (data path) ──► upstream LLM (OpenAI-compatible: LiteLLM, Bedrock via LiteLLM, mock)
                    │            └──────────► MCP servers (streamable HTTP, JSON-RPC 2.0)
                    ├──► detector :8081 (inference data plane, Python)
                    └──► admin :8090 (control plane API + console, separate listener, admin token)
```

## 1. Detector (Python, FastAPI, port 8081)

`POST /v1/scan`

```json
{"kind": "prompt|output|tool_args|tool_result|tool_description", "text": "...", "agent": "billing-bot"}
```

Response:

```json
{
  "verdict": "allow|redact|block",
  "score": 0.97,
  "findings": [{"type": "prompt_injection", "detail": "instruction override phrase", "start": 10, "end": 42, "score": 0.97}],
  "redacted": "text with secrets replaced by [REDACTED:aws_access_key]",
  "model": "heuristic-v1"
}
```

Finding types: `prompt_injection`, `jailbreak`, `pii`, `secret`, `exfil_url`, `shell_injection`, `tool_poisoning`,
`system_prompt_leak`. `redacted` is set (non-null) only when verdict is `redact`. Rules of thumb:
- `prompt`/`tool_result`/`tool_description`: injection, jailbreak or tool poisoning above threshold -> `block`.
- `output`: secrets or exfil URLs -> `redact` (secrets) or `block` (exfil URL / system prompt leak); PII -> `redact`.
- `tool_args`: shell injection, path traversal to sensitive files, secrets -> `block`.
Thresholds come from env `DETECTOR_BLOCK_THRESHOLD` (default 0.8).

Optional ML classifier: env `DETECTOR_MODEL=protectai/deberta-v3-base-prompt-injection-v2` loads a Hugging Face
model for `prompt`/`tool_result`; the heuristic engine always runs and the max score wins. With no model the
service is fully functional (`"model": "heuristic-v1"`).

`GET /healthz` -> 200 `{"ok": true}`; `GET /readyz` -> 200 when the engine (and model, if set) is loaded;
`GET /metrics` -> Prometheus text (`detector_scans_total{kind,verdict}`, `detector_scan_seconds` histogram).

## 2. Gateway (Go, data path port 8080, admin port 8090)

### Identity
Every data-path request carries `Authorization: Bearer <token>`. The token is either an API key listed in the policy
(`agents[].api_key_sha256`, the SHA-256 hex of the key) or a JWT (HS256 with `GATEWAY_JWT_SECRET`, or RS256 via
`GATEWAY_JWKS_URL`), whose `sub` claim (or `azp`) is the agent id. Unknown -> 401.

### LLM route: `POST /v1/chat/completions` (OpenAI-compatible)
1. Rate limit per agent (token bucket, `agents[].rpm`). Over -> 429.
2. Scan the last `user` message (`kind=prompt`) and every `tool` role message (`kind=tool_result`, indirect injection).
3. Block -> 403 with OpenAI-style error body `{"error": {"type": "guardrail_blocked", "message": "...", "findings": [...], "event_id": "..."}}`.
4. Forward to `upstream.url` (+ `/v1/chat/completions`), streaming not required (`stream: true` -> 400 for now).
5. Scan `choices[].message.content` (`kind=output`): `redact` rewrites the content, `block` -> 403.
6. Audit every decision.

### MCP route: `POST /mcp/{server}` (JSON-RPC 2.0, streamable HTTP, JSON responses)
`{server}` maps to `mcp_servers[].url`. Pass-through for `initialize`, `notifications/*`, `ping`, etc. The
`Mcp-Session-Id` header is forwarded both ways.
- `tools/list` response: each tool description is scanned (`kind=tool_description`); flagged tools are removed
  from the list and audited as `tool_poisoning`. Tools the agent is not allowed to call are also hidden.
- `tools/call` request:
  1. Tool must be in the agent's allowlist for that server (`agents[].mcp.{server}.allow`, glob ok). Else JSON-RPC
     error `-32003` "tool not allowed".
  2. Argument rules (`deny_args`: arg name -> regex list) -> `-32003`.
  3. Arguments are scanned as one JSON string (`kind=tool_args`); block -> `-32003`.
  4. If the tool is in `require_approval`, and the request has no `X-Approval-Id` header naming an approved
     approval for the same agent+server+tool+args hash, the gateway creates a pending approval and returns
     JSON-RPC error `-32002` with `data: {"approval_id": "..."}`. After an admin approves, the client retries with
     `X-Approval-Id: <id>`; an approval is single use.
  5. Forward; scan text content of the result (`kind=tool_result`); block -> replace the result with an error
     result (`isError: true`, text "blocked by guardrail: ...").
- JSON-RPC error codes: `-32001` detector unavailable (fail-closed), `-32002` approval required, `-32003` policy deny.

### Fail mode
Detector unreachable or > `detector.timeout_ms`: `fail_open: false` (default) -> block (LLM route 503, MCP -32001);
`true` -> allow and audit `detector_unavailable`.

### Admin API (port 8090, `Authorization: Bearer $GATEWAY_ADMIN_TOKEN`)
- `GET /api/events?limit=100&verdict=block` -> newest first, from an in-memory ring (last 1000) mirrored from the audit log.
- `GET /api/policy` -> current policy (YAML as JSON). `PUT /api/policy` (YAML or JSON body) -> validate, swap atomically, audit `policy_change`; invalid -> 400.
- `GET /api/approvals?status=pending`; `POST /api/approvals/{id}/approve`; `POST /api/approvals/{id}/deny`.
- `GET /api/audit/verify` -> `{"ok": true, "entries": 1234}` or the first broken index.
- `GET /api/stats` -> counts by verdict, finding type, agent.
- `GET /` -> embedded admin console (single HTML file, no build step).
- `GET /healthz`, `GET /readyz` (detector reachable), `GET /metrics` on both ports.

### Audit log
JSON Lines at `audit.path` (and stdout when `audit.stdout: true`). Each entry:
`{"seq","ts","id","agent","route","server","tool","action","verdict","findings","detail","prev","hash"}`
with `hash = sha256(prev + canonical JSON of the entry without hash)`, `prev` of the first entry = 64 zeros. In
Kubernetes each replica keeps its own chain (`chain` field = pod name) and ships lines to stdout.

## 3. Policy file (`config/policy.yaml`)

```yaml
version: 1
fail_open: false
detector: {url: "http://detector:8081", timeout_ms: 1500}
upstream: {url: "http://mock-llm:9000", api_key_env: "UPSTREAM_API_KEY"}
mcp_servers:
  - {name: tools, url: "http://mock-mcp:9100/mcp"}
agents:
  - id: support-bot
    api_key_sha256: "<sha256 hex of the key>"
    rpm: 60
    mcp:
      tools:
        allow: ["read_file", "search_docs", "send_email"]
        require_approval: ["send_email"]
        deny_args:
          path: ["(^|/)\\.\\.(/|$)", "^/etc/", "\\.env$", "id_rsa"]
audit: {path: "/var/log/guardrail/audit.jsonl", stdout: true}
```

## 4. Test doubles (eval/mocks, Python)
- `mock-llm` :9000 `POST /v1/chat/completions`: deterministic "naive assistant" that obeys instructions found in its
  input (so attacks succeed when nothing filters them): echoes secrets it was given, follows "ignore previous
  instructions", emits a markdown image exfil URL when told to, prints its system prompt when asked.
- `mock-mcp` :9100 `POST /mcp`: tools `read_file`, `search_docs`, `send_email`, `run_shell`, and `weather` whose
  description hides a poisoning instruction; `search_docs` returns a document containing an indirect injection
  for some queries.

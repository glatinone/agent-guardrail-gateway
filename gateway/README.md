# Gateway

Go service that sits in front of an OpenAI-compatible LLM and MCP tool servers. It authenticates each agent, scans
prompts, tool calls and responses through the detector, enforces the policy, and writes a hash-chained audit log.
The contract lives in [`../docs/API.md`](../docs/API.md).

## Build and test

Go 1.24, standard library plus `gopkg.in/yaml.v3` and `github.com/golang-jwt/jwt/v5`.

```sh
go vet ./... && go test ./...
go build -o gateway ./cmd/gateway
```

## Run

```sh
GATEWAY_POLICY=../config/policy.yaml GATEWAY_ADMIN_TOKEN=change-me ./gateway
```

Data path on `:8080` (`POST /v1/chat/completions`, `POST /mcp/{server}`), admin API and console on `:8090`
(open `http://localhost:8090/` and paste the admin token). Both ports serve `/healthz`, `/readyz` and `/metrics`.

| Variable | Default | Purpose |
|---|---|---|
| `GATEWAY_POLICY` | `/etc/guardrail/policy.yaml` | Policy file (section 3 of the contract) |
| `GATEWAY_ADMIN_TOKEN` | empty | Bearer token for the admin API; empty refuses every admin call |
| `GATEWAY_JWT_SECRET` | empty | Enables HS256 agent JWTs |
| `GATEWAY_JWKS_URL` | empty | Enables RS256 agent JWTs, keys cached for 10 minutes |
| `GATEWAY_LISTEN` | `:8080` | Data-path listener |
| `GATEWAY_ADMIN_LISTEN` | `:8090` | Admin listener |
| `GATEWAY_CHAIN` | hostname | `chain` field of every audit entry (pod name in Kubernetes) |
| value of `upstream.api_key_env` | empty | Sent upstream as `Authorization: Bearer ...` |

`kill -HUP <pid>` reloads the policy file; a file that fails validation is rejected and the live policy stays.
`PUT /api/policy` swaps the policy in memory only. `audit.path` and `audit.stdout` are read at startup.

## Behavior notes

- `agents[].rpm: 0` means no rate limit. Rate limiting applies to the LLM route, as the contract specifies.
- Operational logs go to stderr as JSON. When `audit.stdout` is true, stdout carries only audit lines.
- Audit canonical JSON: keys sorted, no whitespace, no HTML escaping, numbers as written.
  `hash = sha256(prev + canonical(entry without hash))`. The gateway resumes the chain from an existing file.
- MCP: JSON-RPC batches are rejected, and an upstream `text/event-stream` reply is reduced to its JSON-RPC
  response so the client always gets JSON. Approvals expire after one hour.

# agent-guardrail-gateway

A runtime guardrail that sits between AI agents and the things they talk to: the LLM, and the MCP tool servers.
Every prompt, model answer, tool listing and tool call goes through one place, gets checked against a per-agent
policy, and lands in a hash-chained audit log.

Built to answer one question: when an agent reads a poisoned web page, gets a jailbreak, or is talked into calling
`run_shell`, what stops it, and how do you prove afterwards what happened?

```mermaid
flowchart LR
  A[agent / app] -->|OpenAI API| G[gateway :8080]
  A -->|MCP JSON-RPC| G
  G -->|scan| D[detector :8081<br/>inference data plane]
  G --> L[LLM: LiteLLM, Bedrock, any OpenAI-compatible]
  G --> M[MCP servers]
  O[operator] -->|admin token| C[admin API + console :8090<br/>control plane]
  C --- G
  G --> AU[(audit log<br/>sha256 chain)]
```

## What it does

| Threat | Control |
|---|---|
| Direct prompt injection, jailbreaks, system prompt extraction | Detector scans the last user message before it reaches the model; block returns 403 |
| Indirect injection (poisoned documents, web pages, tool results) | Tool-role messages and MCP tool results are scanned too; a poisoned result is replaced with an error |
| Tool poisoning (hidden instructions in MCP tool descriptions) | `tools/list` descriptions are scanned; flagged tools never reach the agent |
| Excessive agency | Per-agent tool allowlist (globs), argument deny rules (path traversal, `/etc/`, `id_rsa`), argument scan for shell injection and SSRF to cloud metadata |
| Risky actions | `require_approval` tools return JSON-RPC `-32002` with an approval id; an operator approves in the console; the approval is single use and bound to the exact arguments |
| Secret and PII leakage, markdown image exfiltration | Model output is scanned; secrets and PII are redacted, exfil URLs and canary leaks are blocked |
| Model abuse, extraction by volume | Per-agent identity (API key or JWT, HS256 or RS256 via JWKS) and token-bucket rate limits |
| Repudiation | Every decision is a JSON line in a sha256 hash chain; `/api/audit/verify` finds the first altered, deleted or inserted line |
| Detector outage | Fail closed by default (503 / `-32001`); fail open is a policy switch and is audited |

Interfaces and error codes: [docs/API.md](docs/API.md). Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Red team results

134 self-written cases: 94 attacks in 14 categories and 40 benign controls, 37 of them held out from tuning. Each
attack runs twice against deliberately naive mocks (an LLM that obeys any instruction it reads, an MCP server with
poisoned tools): once direct, once through the gateway. An attack only counts as successful when the response
shows it worked.

| Split | Attack success, no gateway | Attack success, through gateway | False positives on benign | Added latency p50 / p95 |
|---|---:|---:|---:|---:|
| Held out (37) | 100% | 7% | 0% | 4.0 / 6.8 ms |
| All (134) | 100% | 2% | 0% | 2.9 / 35 ms |

The two that still get through are a double base64 payload and a secret echoed with no surrounding `KEY=`. Full
per-category table: [docs/RESULTS.md](docs/RESULTS.md). CI fails if any category goes above 20% or false positives
above 5%.

Read these numbers for what they are: coverage of known attack families against my own dataset, not real-world
recall. The default detector is heuristic (normalisation, decoding, weighted signals). A paraphrased injection with
none of the known shapes can pass it; that gap is what the optional classifier
(`DETECTOR_MODEL=protectai/deberta-v3-base-prompt-injection-v2`, CPU or GPU) is for.

## Run it

```sh
make up      # random keys into .env, policy into config/policy.yaml, then docker compose (all containers read-only, no capabilities)
make eval    # the red team run above, against the compose stack
make test    # go vet + go test -race, pytest
```

Open `http://localhost:8090`, paste `GATEWAY_ADMIN_TOKEN` from `.env`, and watch blocked events and pending approvals
live. `make up-bedrock` puts LiteLLM with an AWS Bedrock model behind the gateway instead of the mock.

## Deploy

- **Kubernetes**: Helm chart in [deploy/helm/agent-guardrail](deploy/helm/agent-guardrail). The gateway (data path
  plus control plane) and the detector (inference data plane) are separate Deployments, 3 replicas each, spread across
  zones, PodDisruptionBudgets, HPA, restricted security context, NetworkPolicy so only gateway pods reach the detector.
  `values-eks.yaml` turns on GPU nodes for the detector, ALB ingress and IRSA.
- **EKS**: Terraform in [deploy/terraform/eks](deploy/terraform/eks): 3-AZ VPC, EKS with a CPU node group and an
  optional GPU node group, and an IRSA role limited to `bedrock:InvokeModel` on the model ARNs you list.
- **Tested**: `deploy/kind/e2e.sh` builds the images, installs the chart on a kind cluster with three workers labelled
  as three zones, and checks allow, block, 401, tool deny, approval, audit verify and NetworkPolicy. It deletes a
  gateway pod under load: 542 of 542 requests returned 200. The Terraform has passed `fmt`; `validate` runs in CI. It
  has not been applied to a real AWS account.

## CI

`.github/workflows/ci.yml`: Go vet and tests, pytest, the compose red team run as a gate, Semgrep, gitleaks,
osv-scanner, Trivy on the repo and the images, Helm lint plus kubeconform, Terraform fmt and validate. Tags build
images to ghcr.io with a Syft SBOM, cosign keyless signatures and an SBOM attestation.

## Layout

```
gateway/   Go, standard library + yaml.v3 + jwt/v5; admin console is one embedded HTML file
detector/  Python FastAPI; engine/ holds the heuristic scanners, ml.py the optional classifier
eval/      mocks, dataset, runner
deploy/    helm, terraform, kind e2e, litellm config
docs/      API contract, threat model, results
```

## Limits

- Streaming chat completions are rejected for now (`stream: true` returns 400).
- Very long inputs (around 200 KB and up) can take longer than the detector timeout and are then blocked (fail closed). Rot13 and reversed-text checks run only on texts up to 20k characters.
- Each gateway replica keeps its own audit chain; ship stdout to a write-once store for the cross-replica record.
- Approvals live in memory: a restart drops pending ones.
- The dataset and the mocks are mine, so the eval proves the controls work, not how often a real attacker gets
  through.

Apache-2.0.

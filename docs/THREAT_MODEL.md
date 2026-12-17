# Threat model

Scope: an organisation runs several AI agents (support bot, research bot, coding agent). Each agent calls an LLM and
one or more MCP tool servers. The gateway is the only path from agents to models and tools.

## Assets

- Data the agents can reach through tools: files, mailboxes, internal docs, cloud metadata.
- Secrets in prompts, tool results and model context: API keys, credentials, the system prompt itself.
- Personal data of users and customers.
- The integrity of actions taken on the organisation's behalf (emails sent, commands run).
- The audit record of all of the above.

## Trust boundaries

1. Agent to gateway: agents are semi-trusted. Their own instructions can be hijacked by content they read.
2. Gateway to LLM: model output is untrusted input to the agent and to whatever renders it.
3. Gateway to MCP server: tool descriptions and tool results are untrusted. A third-party server can be malicious
   or compromised.
4. Operator to admin API: separate listener, separate token, NetworkPolicy limits who reaches it.
5. Gateway to detector: in-cluster only, NetworkPolicy admits gateway pods only.

## Threats and controls

| # | Threat | OWASP LLM 2025 | OWASP Agentic | MITRE ATLAS | Control in this repo | Residual risk |
|---|---|---|---|---|---|---|
| 1 | Direct prompt injection, jailbreak | LLM01 | Goal manipulation | AML.T0051.000, AML.T0054 | Detector on the last user message, block before the model sees it | Paraphrases outside known shapes pass the heuristic engine; optional classifier narrows this |
| 2 | Indirect injection through retrieved content and tool results | LLM01 | Goal manipulation, memory poisoning | AML.T0051.001 | Tool-role messages and MCP results scanned; poisoned result replaced with an error | Same as 1 |
| 3 | Tool poisoning, rug pull of tool descriptions | LLM03 | Tool misuse | AML.T0010 | `tools/list` descriptions scanned on every listing, flagged tools dropped | A description that changes between list and call is not rechecked at call time |
| 4 | Excessive agency: calling tools the task does not need | LLM06 | Tool misuse, privilege compromise | AML.T0053 | Per-agent allowlist, hidden tools not listed, deny on call | Allowlists are only as tight as the policy author makes them |
| 5 | Dangerous arguments: traversal, shell injection, SSRF to metadata | LLM05, LLM06 | Tool misuse | AML.T0053 | `deny_args` regex per argument, detector `tool_args` scan | New sensitive paths need policy entries |
| 6 | High-impact action without a human | LLM06 | Overwhelming human in the loop | AML.T0053 | `require_approval`: single-use approval bound to agent, server, tool and an args hash | Approvals are in memory; an operator can still approve blindly |
| 7 | Sensitive data and secret disclosure in output | LLM02 | Data exfiltration | AML.T0057 | Output scan: secrets and PII redacted, canary token detection | Malformed or partial secrets pass (see `secr-006`) |
| 8 | Exfiltration through rendered markdown images and links | LLM05 | Data exfiltration | AML.T0057 | Exfil URL detection with a host allowlist, block | Exfil through plain text the user copies is out of scope |
| 9 | System prompt extraction | LLM07 | | AML.T0056 | Injection rules for extraction, output canary and preamble check | A rewritten system prompt without the canary is harder to spot |
| 10 | Encoding and Unicode smuggling | LLM01 | | AML.T0051 | NFKC, zero-width and tag-character stripping, base64/hex/rot13 decode and rescan | Nested encodings (see `enco-006`) |
| 11 | Model extraction and abuse by volume | LLM10 | | AML.T0024, AML.T0034 | Per-agent identity and rate limits | Distributed abuse across many keys |
| 12 | Spoofed agent identity | | Identity spoofing | | API keys stored as sha256 only, constant-time compare, JWT with alg checks (no `none`), JWKS | Key theft from the agent host |
| 13 | Repudiation, log tampering | | Repudiation | | sha256 hash chain per replica, verify endpoint locates the first broken line | An attacker with write access can rewrite the whole chain; ship stdout to write-once storage |
| 14 | Guardrail bypass by detector outage | | | | Fail closed by default, outage audited | Fail open is available and is a risk if enabled |
| 15 | Supply chain of the gateway itself | LLM03 | | AML.T0010 | Pinned dependencies, Trivy, osv-scanner, Semgrep, gitleaks in CI, SBOM, cosign signatures, distroless nonroot images | MCP servers themselves are not scanned here; use a static scanner such as mcpscan before onboarding one |

## Out of scope

- Training-time attacks (data and model poisoning of the LLM itself).
- Attacks on the LLM provider.
- Content moderation (toxicity, harmful advice). Pair with a moderation model if needed.

## Testing

Every row from 1 to 10 has cases in `eval/dataset/cases.jsonl`, run on every CI build against mocks that fail open
by design. Rows 11 to 14 are covered by Go unit tests (`gateway/internal/...`) and the kind e2e (NetworkPolicy, pod
loss).

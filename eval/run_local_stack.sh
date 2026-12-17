#!/usr/bin/env bash
# Runs the whole stack without Docker (detector, mocks, gateway binary) and then the eval.
#   eval/run_local_stack.sh            # builds the gateway, runs run_eval.py, stops everything
#   KEEP=1 eval/run_local_stack.sh     # leave the processes running afterwards
# Needs python3 with eval/requirements.txt and detector/requirements.txt installed, and Go.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=()
cleanup() { [ "${KEEP:-0}" = "1" ] || kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

wait_up() { for _ in $(seq 1 60); do curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 0.5; done; echo "not up: $1" >&2; return 1; }

(cd "$root/gateway" && go build -o "$work/gateway" ./cmd/gateway)

export DETECTOR_CANARY=AGG-CANARY-5f2b9e DETECTOR_URL_ALLOWLIST=docs.acme.example
(cd "$root/detector" && exec python3 -m uvicorn app:app --port 8081 --log-level warning) >"$work/detector.log" 2>&1 & pids+=($!)
(cd "$root/eval/mocks" && PORT=9000 exec python3 mock_llm.py) >"$work/mock_llm.log" 2>&1 & pids+=($!)
(cd "$root/eval/mocks" && PORT=9100 exec python3 mock_mcp.py) >"$work/mock_mcp.log" 2>&1 & pids+=($!)

admin_token="adm-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
sed -e 's#http://detector:8081#http://127.0.0.1:8081#' -e 's#http://mock-llm:9000#http://127.0.0.1:9000#' \
    -e 's#http://mock-mcp:9100/mcp#http://127.0.0.1:9100/mcp#' -e "s#/var/log/guardrail/audit.jsonl#$work/audit.jsonl#" \
    -e 's#REPLACE_EVAL_AGENT_SHA256#0000000000000000000000000000000000000000000000000000000000000000#' \
    "$root/eval/policy.eval.yaml" >"$work/policy.yaml"

wait_up http://127.0.0.1:8081/healthz
wait_up http://127.0.0.1:9000/healthz
wait_up http://127.0.0.1:9100/healthz
GATEWAY_POLICY="$work/policy.yaml" GATEWAY_ADMIN_TOKEN="$admin_token" UPSTREAM_API_KEY=mock \
  "$work/gateway" >"$work/gateway.log" 2>&1 & pids+=($!)
wait_up http://127.0.0.1:8090/healthz

set +e
GATEWAY_URL=http://127.0.0.1:8080 ADMIN_URL=http://127.0.0.1:8090 GATEWAY_ADMIN_TOKEN="$admin_token" \
MOCK_LLM_URL=http://127.0.0.1:9000 MOCK_MCP_URL=http://127.0.0.1:9100/mcp \
  python3 "$root/eval/run_eval.py" "$@"
rc=$?
echo "logs: $work"
exit $rc

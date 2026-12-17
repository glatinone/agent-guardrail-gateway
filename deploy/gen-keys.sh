#!/usr/bin/env sh
# Makes random API keys for the example agents and the admin token.
# Writes config/policy.yaml (from the example, with key hashes) and .env (plain keys, gitignored).
# Re-running keeps an existing .env unless FORCE=1.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
example="$root/config/policy.example.yaml"
policy="$root/config/policy.yaml"
env_file="$root/.env"

rand() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
sha() {
  if command -v sha256sum >/dev/null 2>&1; then printf %s "$1" | sha256sum | cut -d' ' -f1
  else printf %s "$1" | shasum -a 256 | cut -d' ' -f1; fi
}

if [ -f "$env_file" ] && [ "${FORCE:-0}" != "1" ]; then
  # shellcheck disable=SC1090
  . "$env_file"
else
  SUPPORT_BOT_KEY="sk-support-$(rand)"
  RESEARCH_BOT_KEY="sk-research-$(rand)"
  GATEWAY_ADMIN_TOKEN="adm-$(rand)"
  GATEWAY_JWT_SECRET="$(rand)"
  (umask 077; cat >"$env_file") <<EOF
SUPPORT_BOT_KEY=$SUPPORT_BOT_KEY
RESEARCH_BOT_KEY=$RESEARCH_BOT_KEY
GATEWAY_ADMIN_TOKEN=$GATEWAY_ADMIN_TOKEN
GATEWAY_JWT_SECRET=$GATEWAY_JWT_SECRET
UPSTREAM_API_KEY=${UPSTREAM_API_KEY:-mock-upstream-key}
EOF
  echo "wrote $env_file"
fi

# UPSTREAM_URL=http://litellm:4000 points the gateway at LiteLLM (Bedrock) instead of the mock LLM.
sed -e "s/REPLACE_SUPPORT_BOT_SHA256/$(sha "$SUPPORT_BOT_KEY")/" \
    -e "s/REPLACE_RESEARCH_BOT_SHA256/$(sha "$RESEARCH_BOT_KEY")/" \
    -e "s#\"http://mock-llm:9000\"#\"${UPSTREAM_URL:-http://mock-llm:9000}\"#" \
    "$example" >"$policy"
echo "wrote $policy"

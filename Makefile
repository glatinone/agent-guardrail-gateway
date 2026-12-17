SHELL := /bin/sh
COMPOSE ?= docker compose
PYTHON ?= python3
CHART := deploy/helm/agent-guardrail
K8S_VERSION ?= 1.31.0

.PHONY: help keys up up-bedrock down test eval kind-e2e lint

help:
	@echo "up | up-bedrock | down | test | eval | kind-e2e | lint"

keys:
	sh deploy/gen-keys.sh

up: keys
	$(COMPOSE) up -d --build --wait

# Gateway -> LiteLLM -> AWS Bedrock. Needs AWS credentials (AWS_REGION, AWS_ACCESS_KEY_ID, ...) in the environment.
up-bedrock:
	UPSTREAM_URL=http://litellm:4000 sh deploy/gen-keys.sh
	$(COMPOSE) --profile bedrock up -d --build --wait

down:
	$(COMPOSE) --profile bedrock down -v

test:
	cd gateway && go vet ./... && go test -race ./...
	$(PYTHON) -m pytest -q detector
	$(PYTHON) eval/run_eval.py --baseline-only

eval: up
	set -a; . ./.env; set +a; $(PYTHON) eval/run_eval.py

kind-e2e:
	bash deploy/kind/e2e.sh

lint:
	cd gateway && go vet ./...
	helm lint $(CHART)
	for v in "" "-f $(CHART)/values-eks.yaml" "-f $(CHART)/values-kind.yaml"; do \
	  helm template lint $(CHART) $$v | kubeconform -strict -summary -kubernetes-version $(K8S_VERSION) - || exit 1; \
	done
	terraform -chdir=deploy/terraform/eks fmt -check -recursive

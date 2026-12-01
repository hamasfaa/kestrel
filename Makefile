# Kestrel lab convenience targets. Attacks run against the local lab cluster (docs/lab-setup.md).
# Requires bash and kubectl on PATH. On Windows, run from Git Bash.

SHELL := bash
.DEFAULT_GOAL := help

.PHONY: help attack-1 attack-2 attack-3 attack-4 attack-5 attack-6 attack-all e2e e2e-down

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) \
		| awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

attack-1: ## Scenario 1: interactive shell in container (T1609)
	@bash attacks/attack-1.sh
attack-2: ## Scenario 2: read /etc/shadow via injection (T1003.008)
	@bash attacks/attack-2.sh
attack-3: ## Scenario 3: reverse shell to attacker (T1059)
	@bash attacks/attack-3.sh
attack-4: ## Scenario 4: drop and execute a binary (T1105)
	@bash attacks/attack-4.sh
attack-5: ## Scenario 5: Kubernetes API recon with SA token (T1613/T1552.007)
	@bash attacks/attack-5.sh
attack-6: ## Scenario 6: outbound to mining pool port (T1496, needs S1-08 rule)
	@bash attacks/attack-6.sh
attack-all: ## Run all six scenarios with a summary
	@bash attacks/attack-all.sh

e2e: ## Create a kind cluster, run the e2e suite, then tear it down (needs kind, helm, docker, uv)
	@set -e; \
	. infra/versions.env; \
	( cd responder && docker build -t kestrel-responder:ci . ); \
	kind create cluster --name kestrel-e2e --image "$$KIND_NODE_IMAGE" --config infra/kind/kind-config.yaml; \
	trap 'bash infra/kind/teardown.sh' EXIT; \
	bash infra/kind/setup.sh; \
	( cd responder && uv run pytest -m e2e -v )

e2e-down: ## Delete the e2e kind cluster
	@bash infra/kind/teardown.sh

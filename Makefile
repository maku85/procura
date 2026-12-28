-include .env.example
-include .env
AUDITOR_URL = postgres://procura_auditor:$(AUDITOR_DB_PASSWORD)@localhost:5432/procura
COMPOSE = docker compose -f deploy/local/compose.yaml --env-file $(or $(wildcard .env),.env.example)

.PHONY: up up-opa down logs demo demo-svg test check token audit audit-verify opa-test
up: ## start the local stack and wait until healthy
	$(COMPOSE) up -d --build --wait
up-opa: ## same stack, with the gateway deciding through OPA (Rego in deploy/local/opa)
	OPA_URL=http://opa:8181 $(COMPOSE) up -d --build --wait
demo: ## run the five scripted scenarios against the running stack
	@node packages/demo-agent/src/demo.ts
demo-svg: ## regenerate docs/demo.svg (the README animation) from a fresh demo run
	@node packages/demo-agent/src/demo.ts | node packages/demo-agent/src/demo-svg.ts > docs/demo.svg
down: ## stop the stack and delete its volumes
	$(COMPOSE) down -v
logs:
	$(COMPOSE) logs -f
test: ## unit tests, then integration tests against the running stack (needs `make up`)
	pnpm test
	pnpm test:integration
check: ## typecheck, lint (Biome: also checks formatting), unit tests
	pnpm check
token: ## print a gateway token: make token AGENT=agent-support [FOR=alice]
	@node packages/demo-agent/src/token.ts $(AGENT) $(FOR)
audit: ## query the audit log (read-only role): make audit ARGS="--agent agent-support --user alice"
	@PROCURA_AUDITOR_DATABASE_URL=$(AUDITOR_URL) node packages/gateway/src/cli.ts audit query $(ARGS)
audit-verify: ## verify the audit hash chain: make audit-verify [ARGS="--expect-head HASH"]
	@PROCURA_AUDITOR_DATABASE_URL=$(AUDITOR_URL) node packages/gateway/src/cli.ts audit verify $(ARGS)
opa-test: ## run the Rego unit tests with the OPA image
	docker run --rm -v $(CURDIR)/deploy/local/opa:/p:ro openpolicyagent/opa:1.23.0 test -v /p

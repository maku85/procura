-include .env.example
-include .env
AUDITOR_URL = postgres://procura_auditor:$(AUDITOR_DB_PASSWORD)@localhost:5432/procura
COMPOSE = docker compose -f deploy/local/compose.yaml --env-file $(or $(wildcard .env),.env.example)

.PHONY: up down logs test check token audit audit-verify
up: ## start the local stack and wait until healthy
	$(COMPOSE) up -d --build --wait
down: ## stop the stack and delete its volumes
	$(COMPOSE) down -v
logs:
	$(COMPOSE) logs -f
test: ## unit tests, then integration tests against the running stack (needs `make up`)
	pnpm test
	pnpm test:integration
check: ## lint, format check, typecheck, unit tests
	pnpm check
token: ## print a gateway token: make token AGENT=agent-support [FOR=alice]
	@node packages/demo-agent/src/token.ts $(AGENT) $(FOR)
audit: ## query the audit log (read-only role): make audit ARGS="--agent agent-support --user alice"
	@PROCURA_AUDITOR_DATABASE_URL=$(AUDITOR_URL) node packages/gateway/src/cli.ts audit query $(ARGS)
audit-verify: ## verify the audit hash chain
	@PROCURA_AUDITOR_DATABASE_URL=$(AUDITOR_URL) node packages/gateway/src/cli.ts audit verify

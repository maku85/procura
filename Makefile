COMPOSE = docker compose -f deploy/local/compose.yaml --env-file $(or $(wildcard .env),.env.example)

.PHONY: up down logs test check token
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

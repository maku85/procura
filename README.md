# procura

Identity-aware gateway for the Model Context Protocol: every tool call is authenticated, attributed to the human
it acts for, authorized by versioned policy, and audited. **Work in progress** (milestone M1: transparent proxy, no auth yet).

Targets MCP spec **2026-07-28** with the official TypeScript SDK v2 (`@modelcontextprotocol/server` / `client` 2.4.0).

## Local stack

Requires Docker, Node.js ≥ 22.18 and pnpm 11 (`corepack enable`).

```sh
pnpm install
make up      # gateway, Keycloak, Postgres, Redis, demo MCP servers (notes, customers)
make test    # unit + integration tests against the stack
make down    # stop and delete volumes
```

| Service   | URL                                   | Notes                                        |
| --------- | ------------------------------------- | -------------------------------------------- |
| gateway   | http://localhost:3000/mcp             | aggregates upstreams as `<upstream>__<tool>` |
| Keycloak  | http://localhost:8080 (admin / admin) | realm `procura`, demo-only credentials       |
| notes     | http://localhost:3101/mcp             | in-memory notes, no auth yet (M2)            |
| customers | http://localhost:3102/mcp             | fake PII for the redaction demo              |
| Postgres  | localhost:5432                        | audit store (M4)                             |
| Redis     | localhost:6379                        | quotas (M6)                                  |

All ports bind to 127.0.0.1. Secrets in `.env.example` are demo values; copy to `.env` to override.

## Use with Claude Code

With the stack running:

```sh
claude mcp add --transport http procura http://localhost:3000/mcp
```

Claude Code then sees `notes__read_note`, `customers__search`, etc. The gateway serves both current
(2026-07-28) and 2025-era MCP clients. **There is no authentication yet (M2)**: the gateway binds to 127.0.0.1 only.

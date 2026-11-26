# procura

Identity-aware gateway for the Model Context Protocol: every tool call is authenticated, attributed to the human
it acts for, authorized by versioned policy, and audited. **Work in progress** (milestone M3: authorization policy; audit log comes in M4).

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

## Identity model

Every request to `/mcp` needs `Authorization: Bearer <token>` issued by the configured OIDC issuer for the
gateway's audience. The gateway derives an identity from the token claims:

| Token                                      | `agentId`                  | `userId` / `userName`        |
| ------------------------------------------ | -------------------------- | ---------------------------- |
| Agent alone (client credentials)           | `client_id`                | `null`                       |
| Agent for a user (RFC 8693 token exchange) | `azp`                      | `sub` / `preferred_username` |
| Token with an RFC 8693 `act` claim         | `act.client_id \| act.sub` | `sub` / `preferred_username` |

The raw token never goes past authentication: request handlers only see the derived identity, and upstreams are
called with the gateway's **own** client-credentials token (each upstream accepts only tokens for its own audience).
Unauthenticated requests get `401` with `WWW-Authenticate: Bearer resource_metadata=...` pointing to the RFC 9728
document at `/.well-known/oauth-protected-resource/mcp`.

```sh
make token AGENT=agent-support            # agent alone
make token AGENT=agent-support FOR=alice  # agent acting for alice (token exchange)
```

The demo obtains alice's own token with a password grant on a demo-only client so it can run without a browser;
a real deployment gets the user token from an interactive login (authorization code + PKCE).

## Authorization policy

Policies are YAML ([deploy/local/config/policy.yaml](deploy/local/config/policy.yaml)), validated at startup (the
gateway refuses to start on an invalid policy) and hot-reloaded on change (an invalid edit is rejected and the
previous policy stays active). Each policy is versioned by content hash, and every decision is logged with it.

```yaml
version: 1
default: deny # the only accepted value
rules:
  - id: support-agent-reads-customers
    agents: [agent-support] # or: any
    users: any # any = a delegated user is required | none = agent acting alone | [alice, bob]
    tools: ['customers__get_*', 'customers__search'] # globs over <upstream>__<tool>
    args: { id: { in: [c1, c2] } } # optional; also { equals: v } and { matches: regex }
    effect: allow # or deny
    reason: 'shown to the agent when this rule decides' # optional
```

- **Deny-overrides:** any matching `deny` wins, then any matching `allow`, otherwise deny. Rule order does not
  matter, and adding an allow rule can never punch through a deny.
- **`tools/list` is filtered** per identity. A rule with `args` conditions cannot be decided without arguments: a
  conditional allow shows the tool, a conditional deny does not hide it. Calls are always checked in full.
- **A denied call** returns a tool result with `isError: true` and the reason, so the model can explain the refusal
  instead of retrying. It never reaches the upstream.

## Use with Claude Code

With the stack running:

```sh
claude mcp add --transport http procura http://localhost:3000/mcp \
  --header "Authorization: Bearer $(make -s token AGENT=agent-support FOR=alice)"
```

Claude Code then sees `notes__read_note`, `customers__search`, etc., acting as `agent-support` for `alice`.
Demo tokens live 15 minutes; re-run the command to refresh. The gateway serves both current (2026-07-28) and
2025-era MCP clients.

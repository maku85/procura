# procura

**An identity-aware gateway for the Model Context Protocol that makes "agent X acted for user Y" a first-class,
verifiable fact.** procura sits between AI agents and MCP servers. Every tool call is authenticated, attributed
to the human the agent acts for (OAuth 2.0 Token Exchange, RFC 8693), authorized by a versioned policy, stripped
of secrets and PII, metered, traced, and written to a tamper-evident audit log. Many MCP gateways route and
filter traffic; procura is built so that, months later, you can prove **which agent did what, for whom, under
which rule, with which result**.

![make demo: an allowed call with PII redacted, a write denied without a user, a secret blocked, a quota running out, and the audit trail with its hash chain verified](docs/demo.svg)

> **Deployable, verified in CI, not deployed.** Everything runs locally at zero cost with Docker Compose. The
> AWS CDK stack is synthesized and checked by cdk-nag and CDK tests in CI, but has never been deployed.

Targets the MCP specification **2026-07-28** with the official TypeScript SDK v2 (2.4.0); 2025-era clients
still work.

## How it works

```mermaid
flowchart LR
  subgraph agents[AI agents]
    A1[agent-support]
    A2[agent-ops]
    CC[Claude Code]
  end
  IdP[(Keycloak / Cognito<br/>OIDC + token exchange)]
  subgraph gw[procura gateway]
    direction TB
    AN[authn] --> RI[input redaction] --> PO[policy<br/>YAML or OPA] --> QU[quota] --> UP[upstream call] --> RO[output redaction] --> AU[audit]
  end
  agents -- "Bearer token (agent, or agent-for-user)" --> AN
  agents -. token exchange .-> IdP
  AN -. JWKS .-> IdP
  UP -- "gateway's own token" --> S1[notes MCP server]
  UP -- "gateway's own token" --> S2[customers MCP server]
  QU <--> R[(Redis<br/>quota counters)]
  AU --> PG[(Postgres<br/>append-only, hash-chained)]
  gw -- OTLP --> OT[OTel Collector] --> J[Jaeger] & P[Prometheus]
```

A `tools/call` from an agent acting for a user:

```mermaid
sequenceDiagram
  autonumber
  participant U as alice
  participant A as agent-support
  participant K as IdP
  participant G as procura
  participant S as customers MCP server
  participant D as audit (Postgres)
  U->>K: log in (alice's own token, audience includes agent-support)
  A->>K: token exchange: alice's token + agent credentials
  K-->>A: token: sub = alice, azp = agent-support, aud = procura-gateway
  A->>G: tools/call customers__get_customer {id: c1} (Bearer)
  G->>G: authn: verify signature, issuer, audience, expiry → identity (agent, user)
  G->>G: input redaction: secrets in arguments? → deny
  G->>G: policy: may agent-support call this tool for alice? → allow / deny + rule + reason
  G->>G: quota: (agent, user, tool) under its limit? alert at 80% and 100%
  G->>D: intent row: who, for whom, tool, decision, rule (if this write fails, the call is not forwarded)
  G->>S: tools/call get_customer {id: c1} with the gateway's own token
  S-->>G: {email, iban, phone, ...}
  G->>G: output redaction: email, IBAN, phone → [REDACTED:*]
  G->>D: outcome row: who, for whom, tool, decision, rule, outcome, latency, trace id
  G-->>A: redacted result (or the reason it was denied)
```

The order is deliberate (a denied call never consumes quota; a secret never reaches the policy engine); see
[docs/architecture.md](docs/architecture.md).

## Quickstart

Requires Docker, Node.js ≥ 22.18 and pnpm 11 (`corepack enable`).

```sh
pnpm install
make up      # 11 containers: gateway, Keycloak, Postgres, Redis, OPA, 2 demo MCP servers, OTel, Jaeger, Prometheus
make demo    # the five scenarios below; exits 1 if any behaves unexpectedly
make down    # stop everything and delete the volumes
```

Measured from cold (no images in the local Docker cache, empty `node_modules`, warm pnpm store) on one
developer laptop: **about 70 seconds** in total (`make up` 62 s, of which most is pulling about 2.5 GB of
images). A slower connection mostly lengthens the first pull.

`make demo` output (abridged):

```
1. agent-support, acting for alice, reads customer c1
   result: { "id": "c1", "name": "Ada Rossi", "email": "[REDACTED:email]", "iban": "[REDACTED:iban]", "phone": "[REDACTED:phone]" }
   ✔ allowed by policy (support-agent-reads-customers)
   ✔ email, IBAN and phone redacted in the output

2. agent-support, with no user, tries to delete note n1
   result: Denied by policy (rule no-writes-without-user): Write operations require a delegated human user
   ✔ n1 still exists: the call never reached the notes server

3. agent-ops, acting for bob, puts a (fake) AWS access key in a note
   result: Denied: Input contains aws_access_key: blocked by the redaction policy

4. agent-support, acting for alice, searches customers until the quota (5 per minute) runs out
   5 calls allowed, call 6 denied
   result: Denied: Quota exceeded: 5 calls per 1m (quota support-search); resets at 2026-11-27T09:35:00.000Z

5. audit: everything agent-support did for alice during this demo
   #92   tool_call   customers__get_customer  allow [support-agent-reads-customers] success
   #99   quota_alert customers__search        80% of quota support-search used (4/5 per 1m); resets at ...
   #101  quota_alert customers__search        100% of quota support-search used (5/5 per 1m); resets at ...
   #103  tool_call   customers__search        deny [quota:support-search]
   ✔ hash chain intact (103 events)

✔ all 5 scenarios behaved as expected
```

| Service    | URL                                   | Notes                                                              |
| ---------- | ------------------------------------- | ------------------------------------------------------------------ |
| gateway    | http://localhost:3000/mcp             | MCP endpoint; tools exposed as `<upstream>__<tool>`                |
| Keycloak   | http://localhost:8080 (admin / admin) | realm `procura`: users alice, bob; agents agent-support, agent-ops |
| notes      | http://localhost:3101/mcp             | in-memory notes; accepts only the gateway's token                  |
| customers  | http://localhost:3102/mcp             | fake PII; accepts only the gateway's token                         |
| Jaeger     | http://localhost:16686                | traces (service `procura-gateway`)                                 |
| Prometheus | http://localhost:9090                 | metrics (`procura_*`)                                              |
| OPA        | http://localhost:8181                 | Rego engine, used with `make up-opa`                               |
| Postgres   | localhost:5432                        | audit store                                                        |
| Redis      | localhost:6379                        | quota counters                                                     |

Every port binds to 127.0.0.1. All credentials are demo values from [.env.example](.env.example); copy it to
`.env` to change them.

## Use with Claude Code

```sh
claude mcp add --transport http procura http://localhost:3000/mcp \
  --header "Authorization: Bearer $(make -s token AGENT=agent-support FOR=alice)"
```

Claude Code then acts as `agent-support` for `alice` and sees only the tools the policy allows. Demo tokens
live 15 minutes; re-run the command to refresh. (Claude Code's own OAuth login against Keycloak is not set up:
it would need Claude Code registered as a Keycloak client.)

## Configuration reference

The gateway reads one YAML file ([deploy/local/config/gateway.yaml](deploy/local/config/gateway.yaml)),
validated at startup. `${NAME}` placeholders are replaced from the environment (an unset one is an error).

### Identity

Every request to `/mcp` needs `Authorization: Bearer <token>` from the configured issuer, for the gateway's
audience. Requests without one get `401` with `WWW-Authenticate: Bearer resource_metadata=...`, pointing to the
RFC 9728 document at `/.well-known/oauth-protected-resource/mcp`.

```yaml
auth:
  profile: keycloak # or cognito: how claims map to agent and user
  issuer: http://localhost:8080/realms/procura
  audience: procura-gateway
  jwksUrl: http://keycloak:8080/realms/procura/protocol/openid-connect/certs
```

The identity is `{ agentId, userId | null, userName, scopes, tokenId }`; `userId: null` means the agent acts
alone. The mapping per IdP is in [docs/architecture.md](docs/architecture.md#identity).

```sh
make token AGENT=agent-support            # the agent acting alone (client credentials)
make token AGENT=agent-support FOR=alice  # the agent acting for alice (token exchange)
```

The demo gets alice's own token with a password grant on a demo-only client so it runs without a browser; a
real deployment gets it from an interactive login (authorization code + PKCE).

Upstreams are called with the gateway's **own** client-credentials token (`upstreamAuth`, secret from
`PROCURA_UPSTREAM_CLIENT_SECRET`). Agent tokens never leave the gateway. Each upstream gets its own token: give it a
`scope` that makes the IdP issue a token for that upstream only, so a compromised upstream cannot replay it at
another one. Without `scope`, the token carries whatever audience the IdP grants by default.

```yaml
upstreams:
  - { name: notes, url: http://notes:3000/mcp, scope: upstream-notes }
```

### Policy

```yaml
policy: { engine: yaml, file: policy.yaml } # or { engine: opa, url: http://opa:8181 }
```

[policy.yaml](deploy/local/config/policy.yaml):

```yaml
version: 1
default: deny # the only accepted value
rules:
  - id: support-agent-reads-customers
    agents: [agent-support] # or: any
    users: any # any = a delegated user is required | none = agent acting alone | [alice, 'sub:<id>']
    tools: ['customers__get_*', 'customers__search'] # globs over <upstream>__<tool>
    args: { id: { in: [c1, c2] } } # optional; also { equals: v } and { matches: regex }
    effect: allow # or deny
    reason: 'shown to the agent when this rule decides' # optional
```

- **Deny-overrides:** any matching `deny` wins, then any `allow`, otherwise deny. Rule order does not matter.
- **Users by name or by subject:** a plain entry matches the username, which can change if the IdP allows it; `sub:<id>`
  matches the stable token subject. Prefer it for real users, above all in `deny` rules, which a rename would evade.
  The id is `userId` in `make audit ARGS="--user alice --json"`.
- **`tools/list` is filtered** per identity. A conditional allow shows the tool; a conditional deny does not hide
  it; calls are always checked in full.
- **A denied call** returns `isError: true` with the rule and reason (so the model can explain the refusal) and
  never reaches the upstream.
- **Validated and versioned:** unknown keys, invalid regexes and `default: allow` are rejected; each policy is
  versioned by content hash, recorded with every decision.
- **Hot reload:** edits apply within a second; an invalid edit is rejected, the previous policy stays, and both
  are audited.

**OPA (Rego):** `make up-opa` runs the same stack with decisions from
[procura.rego](deploy/local/opa/procura.rego). The gateway POSTs `{ identity, tool, args, listing }` to
`/v1/data/procura/decision` and expects `{ effect, rule_id, reason, version }`. Any OPA error (unreachable,
timeout, undefined or malformed decision) denies, audited as `decision = error`. One table of cases is checked
against both engines, and the whole integration suite runs on both in CI. `make opa-test` runs the Rego tests.

### Redaction and secret detection

```yaml
redaction:
  detectors:
    private_key: { input: block, output: block }
  custom:
    - { name: internal_ticket, pattern: 'TICKET-\d{6}', input: allow, output: redact }
```

| Detector         | Matches                                                        | Default input | Default output |
| ---------------- | -------------------------------------------------------------- | ------------- | -------------- |
| `private_key`    | PEM private keys (also truncated ones)                         | block         | redact         |
| `aws_access_key` | `AKIA…` / `ASIA…` access key ids                               | block         | redact         |
| `jwt`            | `eyJ….eyJ….…`                                                  | block         | redact         |
| `bearer_token`   | `Bearer <token>`                                               | block         | redact         |
| `api_key`        | known prefixes: `sk-`, `ghp_`/`gho_`/…, `github_pat_`, `xox?-` | block         | redact         |
| `iban`           | IBANs that pass the mod-97 checksum                            | allow         | redact         |
| `email`          | email addresses                                                | allow         | redact         |
| `phone`          | international numbers (`+CC …`, 8–15 digits)                   | allow         | redact         |

- **Inputs:** `block | allow`. A block denies the call before policy evaluation; the message names the kind of
  secret, never its value. Inputs are never rewritten, which would silently break legitimate calls.
- **Outputs:** `redact | block | allow`, applied to results, structured content and upstream error messages.
- **Logs and audit copies** are always fully redacted, whatever the actions.

### Quotas

```yaml
quotas:
  alertWebhook: https://hooks.example.com/procura # optional
  rules:
    - {
        id: support-search,
        agents: [agent-support],
        users: any,
        tools: ['customers__search'],
        limit: 5,
        window: 1m,
      }
```

Fixed windows (`s`, `m`, `h`, `d`) per rule, agent, user and tool; the tightest matching rule decides. Only
calls the policy allowed count. At 80% and 100%, once per window: a log line, a `quota_alert` audit row and the
webhook (2 s timeout, never blocks the call). Past the limit, calls are denied with the reset time. Redis down:
quota-covered calls are denied (fail closed).

### Audit log

```sh
make audit ARGS="--agent agent-support --user alice --from 2026-11-27T00:00:00Z --to 2026-11-28T00:00:00Z"
make audit ARGS="--agent agent-support --user none"   # the agent acting alone
make audit ARGS="--type quota_alert --json"
make audit-verify                                     # recompute the hash chain, list calls without an outcome
make audit-verify ARGS="--expect-head <hash>"         # also fail if a head saved earlier is no longer in the chain
```

One row per tool call (allowed, denied, failed) and per policy or quota event, in the Postgres table
`audit_events`. An allowed call also gets a `tool_call_intent` row **before** it is forwarded; if that write
fails, the call is denied and never reaches the upstream. An intent without its outcome row is a call whose
result was lost (the gateway or Postgres failed mid-call): `make audit-verify` lists them. The gateway's role can only insert and select; triggers block updates and deletes even for the
owner; a hash chain makes edits, deletions and reordering detectable. Inputs and outputs are stored redacted,
plus an HMAC of the input. Each row carries the trace id of its request.

### Observability

With `OTEL_EXPORTER_OTLP_ENDPOINT` set, the gateway exports traces and metrics over OTLP/HTTP.

- **Traces:** one per request (`mcp.request`) with spans `authn`, `redaction`, `policy`, `quota`,
  `upstream.call`, `audit.write`; attributes are identifiers and decisions, never payloads. Trace context
  continues from the caller (`_meta.traceparent` or the HTTP header) and is passed to upstreams in `_meta`.
- **Metrics:** `procura_tool_calls_total{agent,tool,decision,outcome}`,
  `procura_denials_total{agent,tool,kind}`, `procura_upstream_duration_milliseconds`, `procura_quota_usage`,
  `procura_quota_alerts_total`. The user is deliberately not a label (one series per person does not scale).
  A tool no upstream has listed is labelled `unknown`; audit rows and traces keep the name the caller sent.

## AWS (deployable, verified in CI, not deployed)

The CDK stack in [infra/](infra/) is environment-agnostic (`cdk synth` needs no credentials): a VPC; ECS
Fargate behind an HTTPS ALB with a `migrate` container, the gateway and an AWS Distro for OpenTelemetry
sidecar; RDS for PostgreSQL; ElastiCache for Redis; a Cognito user pool with a resource server and
client-credentials agents; secrets in Secrets Manager; a least-privilege task role. cdk-nag (AwsSolutions) runs
on every synth and fails it on any finding not acknowledged with a written reason.

```sh
pnpm synth && pnpm test:infra
```

**Cognito and token exchange.** Cognito supports RFC 8693 token exchange since 2026-11-12 (Essentials and Plus
plans) and issues an `act` claim with an actor token, which procura reads. The stack enables
`ALLOW_TOKEN_EXCHANGE_DELEGATION` on the agent clients through an L1 override: the CloudFormation docs list the
value, but the schema bundled with CDK 2.278 does not yet (synth warns, acknowledged). **Unverified until
deployed:** that CloudFormation accepts it, and that Cognito allows it on a client-credentials client. Cognito
does not evaluate `may_act`, so who may act for whom stays in procura's policy. If Cognito's behavior turns out
to differ, run Keycloak on Fargate: the gateway accepts any OIDC issuer.

## Security

The [threat model](docs/threat-model.md) covers prompt injection through tool outputs, confused deputy, token
passthrough, over-privileged agents, secrets leaking into logs, audit log tampering and denial of wallet: for
each, the mitigation in procura, the test that proves it, and the known gaps. Every component that gates a call
**fails closed** ([ADR 0005](docs/adr/0005-fail-closed.md)).

## Why not agentgateway or Pomerium?

**For production, use one of them** (or a commercial gateway). procura is a lab project with a single
maintainer; they have teams, releases and a security process, and they already cover much of what procura
does. From their documentation, December 2026:

- [**agentgateway**](https://agentgateway.dev) (a Linux Foundation project, written in Rust) proxies MCP, A2A,
  LLM and HTTP traffic. It validates OAuth tokens as an MCP resource server, authorizes individual MCP tools
  with CEL rules, rate-limits per client and per tool, masks tool calls with guardrails, exchanges credentials
  for backends (RFC 8693), and exports OpenTelemetry metrics, traces and logs.
- [**Pomerium**](https://www.pomerium.com/docs/capabilities/mcp) is an identity-aware proxy. It runs OAuth 2.1
  for MCP clients, blocks individual tools in its policy language, and holds each user's upstream OAuth
  tokens (GitHub, Notion…) so the MCP server acts as that user.

procura is a study of two things neither of them puts at the center:

- **The agent and the user are two identities in the same call.** The agent authenticates as itself and
  exchanges its token for one that names the user it acts for. Policy decides on the pair, and every record
  keeps both. In Pomerium the agent receives the user's own token, so the agent and the user look the same
  to policy and to the logs. In agentgateway, token exchange is documented for credentials towards backends.
- **The audit log is evidence, not logging.** Hash-chained rows that the gateway can only insert, with the
  rule and the policy version that decided, inputs and outputs redacted before they are stored, and an intent
  row written before the call is forwarded: if that write fails, the call does not happen. Both projects log
  tool calls (agentgateway can also store its logs in a database), but neither documents a tamper-evident
  audit trail, and Pomerium logs tool parameters as they are.

These are the parts to read in procura: the [ADRs](docs/adr/), the [threat model](docs/threat-model.md) and
the audit code in `packages/gateway/src/audit/`. The limits are listed below.

## Limitations

Honest list, roughly by importance:

- **No defense against injected instructions as such**: procura limits what an injected tool call can do, but
  does not detect instructions in tool outputs, and passes upstream tool descriptions through unscanned.
- **The audit hash chain is not anchored outside Postgres**: an owner who drops the triggers can rewrite the
  whole tail consistently or truncate the newest rows. `make audit-verify` detects both only up to a head hash you
  saved elsewhere and pass with `--expect-head`; procura does not save it for you.
- **A call's outcome can still be lost**: if Postgres fails mid-call, the side effect happened and its intent
  row records who asked for it, but not whether it succeeded or what it returned.
- **Failed authentications and `tools/list` are not audited**: rejected tokens appear only in the logs, because
  unauthenticated callers must not be able to write to the append-only table.
- **Redaction is pattern-based**: shapeless secrets and local-format PII pass.
- **Upstreams see the gateway, not the user** (no per-user identity propagation).
- **Tokens are validated locally**: a revoked token works until it expires.
- **Quotas count calls, not cost**, over fixed windows (up to 2× at a window edge).
- **`users:` entries without `sub:` match the mutable username** (the demo policy uses names, for readability).
- **Not proxied**: MCP resources, prompts, change notifications, multi-round-trip `input_required` results.
- **Availability depends on** Postgres, Redis (for quota-covered tools), the IdP and, with OPA, OPA, by design.
- **AWS**: never deployed; no gateway→upstream credentials; RDS certificate verification not wired; ALB access
  logs not supported in regions launched after August 2022.

## Repository

```
packages/gateway/       the gateway (src/, test/)
packages/demo-servers/  notes and customers MCP servers
packages/demo-agent/    token helper and the scripted demo
deploy/local/           Compose stack, Keycloak realm, gateway config and policy, Rego, OTel, Prometheus
deploy/aws/             AWS gateway image with its config and policy
infra/                  AWS CDK stack and its tests
tests/integration/      tests against the running stack
docs/                   architecture, threat model, ADRs
```

Decisions: [policy engine](docs/adr/0001-policy-engine.md) ·
[identity provider](docs/adr/0002-identity-provider.md) · [audit store](docs/adr/0003-audit-store.md) ·
[MCP revision and SDK](docs/adr/0004-mcp-2026-sdk-v2.md) · [fail closed](docs/adr/0005-fail-closed.md)

## Development

```sh
make check        # lint, format check, typecheck, unit tests
make test         # unit tests + integration tests against the running stack
make up-opa       # the stack with the OPA engine
make opa-test     # Rego unit tests
pnpm synth        # AWS CDK synth with cdk-nag
pnpm test:infra   # CDK assertion tests
make logs         # follow the stack's logs
make demo-svg     # regenerate docs/demo.svg (the animation above) from a fresh demo run
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs all of it on every push and pull request,
including the integration suite twice (YAML and OPA), with actions pinned to commit SHAs and no deploy job.

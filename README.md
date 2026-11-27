# procura

Identity-aware gateway for the Model Context Protocol: every tool call is authenticated, attributed to the human
it acts for, authorized by versioned policy, and audited. **Work in progress** (milestone M9: AWS CDK stack and CI; documentation and threat model come in M10).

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

### OPA (Rego) engine

The same decisions can come from Open Policy Agent instead of the built-in YAML engine:

```yaml
policy: { engine: opa, url: http://opa:8181 } # optional: decisionPath (default procura/decision), timeoutMs (default 1000)
```

```sh
make up-opa    # same stack, gateway decides through OPA (deploy/local/opa/procura.rego)
make opa-test  # Rego unit tests with the OPA image
```

- **Contract:** the gateway POSTs `{ identity: { agentId, userId, userName, scopes }, tool, args, listing }` to
  `/v1/data/procura/decision` and expects `{ effect, rule_id, reason, version }`. The Rego file declares its own
  `version`, recorded with every decision in the audit log.
- **Fail closed:** OPA unreachable, slow (timeout), an undefined decision (policy not loaded) or a malformed one
  denies the call, audited as `decision = error` (`policy_unavailable`); `tools/list` then shows nothing.
- **Hot reload** is OPA's job (`opa run --watch`); the gateway sees the new `version` on the next decision.
- **Parity:** the demo policy exists in both languages, and one table of cases
  ([demo-policy-cases.ts](packages/gateway/test/demo-policy-cases.ts)) is checked against both engines, so
  the engines are interchangeable on the demo. When several deny rules match, YAML reports the first in file order
  and the Rego the lexically smallest id: same effect, possibly a different `rule_id`.

## Audit log

Every `tools/call` (allowed, denied or failed) and every policy load, reload or rejected reload is one row in the
Postgres table `audit_events`: who (agent, user `sub` and username, token id), what (upstream, tool, keyed hash of
the input), the decision (rule, reason, policy version) and the outcome (success/error, error code, latency).

```sh
make audit ARGS="--agent agent-support --user alice --from 2026-11-26T00:00:00Z --to 2026-11-27T00:00:00Z"
make audit ARGS="--agent agent-support --user none"   # the agent acting alone
make audit ARGS="--type policy_reload --json"
make audit-verify                                     # recompute the hash chain
```

How it resists tampering:

- **Least privilege:** the gateway connects as `procura_gateway` (INSERT + SELECT only); the CLI uses
  `procura_auditor` (SELECT only). Migrations run once, as the owner, in a separate `migrate` container.
- **Triggers:** `UPDATE`, `DELETE` and `TRUNCATE` raise an error, even for the owner, unless the triggers are
  dropped first.
- **Hash chain:** each row stores `prev_hash` and `row_hash = sha256(prev_hash + canonical row)`. Editing,
  deleting, inserting or reordering rows breaks `make audit-verify`, even if the attacker recomputes the edited
  row's hash. **Limit:** deleting the newest rows is not detectable from the table alone; keep a copy of the
  printed head hash elsewhere to catch that.
- **No raw payloads:** `input_redacted` and `output_redacted` hold fully redacted copies (output capped at 4 KB);
  `input_hash` is an HMAC (key `AUDIT_HASH_KEY`), so low-entropy inputs cannot be recovered by brute force.
- **Fail closed on writes:** if the audit row cannot be written, the client gets an error. Known gap: for an
  allowed call the upstream has already run by then.

## Redaction and secret detection

Configured under `redaction:` in [gateway.yaml](deploy/local/config/gateway.yaml). Built-in detectors:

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

Add your own with `custom: [{ name, pattern, input, output }]`.

- **Inputs** are inspected before policy evaluation: `block` denies the call (audited as `redaction:<detector>`,
  the message names the kind of secret, never its value); inputs are never rewritten, since that would silently
  break legitimate calls.
- **Outputs** (results, structured content and upstream error messages) are rewritten to `[REDACTED:<detector>]`
  before they leave the gateway; `block` replaces the whole result with an error.
- **Logs and audit copies** are always fully redacted, regardless of the actions above.
- Detection is pattern-based: it misses secrets with no recognizable shape (a random password) and PII in local
  formats (national phone numbers). It is a safety net, not a guarantee.

## Quotas and alerts

Configured under `quotas:` in [gateway.yaml](deploy/local/config/gateway.yaml):

```yaml
quotas:
  alertWebhook: https://hooks.example.com/procura # optional
  rules:
    - id: support-search
      agents: [agent-support] # or: any
      users: any # same as policies; omit for everyone
      tools: ['customers__search'] # globs over <upstream>__<tool>
      limit: 5
      window: 1m # s, m, h, d (fixed windows)
```

- Counters are kept in Redis **per rule, agent, user and tool**, so one user cannot exhaust another's quota.
  Every matching rule applies; the tightest one decides.
- **Only calls the policy allowed are counted**: an agent hammering denied calls cannot burn the user's quota.
  Calls that fail upstream still count (they still cost).
- At **80%** and **100%** of a quota, an alert is emitted **once per window**: a `warn` log line, a `quota_alert`
  row in the audit log and, if configured, a JSON POST to `alertWebhook` (2 s timeout, never blocks the call).
- Past the limit, calls are denied with the reason and the reset time; the audit row records
  `quota:<rule>` and `quota_remaining = 0`.
- **Redis down → fail closed** for calls covered by a quota (`Quota service unavailable`, audited as
  `decision = error`); tools without a quota keep working. The client reconnects on its own.

## Observability

The gateway exports OTLP/HTTP to an OpenTelemetry Collector (`OTEL_EXPORTER_OTLP_ENDPOINT`), which sends traces
to Jaeger and exposes metrics to Prometheus. Without that variable, telemetry is off and costs nothing.

**Traces:** one trace per request, `mcp.request`, with child spans `authn`, `redaction` (input and output),
`policy`, `quota`, `upstream.call` and `audit.write`. Attributes: `mcp.method.name`, `gen_ai.tool.name`,
`procura.agent.id`, `procura.user.id`, `procura.decision`, `procura.outcome`, the policy rule and version.
Never payloads, tokens or error messages: only identifiers, decisions and detector names.

- Every audit row stores its `trace_id`: paste it into Jaeger to see the request behind a decision.
- An incoming `_meta.traceparent` (2026-07-28 spec) or W3C `traceparent` header continues the caller's trace;
  upstream calls carry `_meta.traceparent`, so a traced upstream joins the same trace.

**Metrics** (Prometheus names):

| Metric                                   | Labels                                                                |
| ---------------------------------------- | --------------------------------------------------------------------- |
| `procura_tool_calls_total`               | `agent`, `tool`, `decision`, `outcome`                                |
| `procura_denials_total`                  | `agent`, `tool`, `kind` (policy, redaction, quota, quota_unavailable) |
| `procura_upstream_duration_milliseconds` | `upstream`, `outcome` (histogram)                                     |
| `procura_quota_usage`                    | `agent`, `tool` (histogram of count/limit)                            |
| `procura_quota_alerts_total`             | `rule`, `threshold`                                                   |

The user is deliberately **not** a metric label (one series per person does not scale); per-user detail lives
in traces and the audit log.

## AWS deployment: deployable, verified in CI, not deployed

> **Deployable, verified in CI, not deployed.** The CDK stack in [infra/](infra/) is synthesized and checked by
> cdk-nag (AwsSolutions) and by CDK assertion tests on every CI run, without AWS credentials. It has never been
> deployed: nothing below has run against a real AWS account.

```sh
pnpm synth       # cdk synth; any unacknowledged cdk-nag finding fails it
pnpm test:infra  # CDK assertion tests
```

What the stack defines (environment-agnostic, no context lookups):

- **Network:** VPC across 2 AZs with public, private (egress) and isolated subnets; VPC flow logs.
- **Gateway:** ECS Fargate service (2 tasks, private subnets) behind an internet-facing ALB. HTTPS listener with
  a `CertificateArn` parameter, HTTP redirected to HTTPS, access logs to S3, invalid headers dropped.
  Each task runs three containers: `migrate` (runs the migrations as DB owner, then exits), `gateway` (starts
  only if `migrate` succeeded; read-only root filesystem) and an **AWS Distro for OpenTelemetry** sidecar
  (traces to X-Ray, metrics to CloudWatch via EMF).
- **Audit store:** RDS for PostgreSQL 17, encrypted, multi-AZ, isolated subnets, deletion protection; owner
  credentials in Secrets Manager with rotation. The gateway connects as `procura_gateway`, not the owner.
- **Quota store:** ElastiCache for Redis, encrypted in transit and at rest, multi-AZ, AUTH token from Secrets
  Manager.
- **Identity:** Cognito user pool (Essentials plan), resource server `procura-gateway` (scope `tools`) and
  client-credentials app clients `agent-support` and `agent-ops`. The gateway uses `auth.profile: cognito`.
- **Least privilege:** the task role can only write X-Ray traces and its own metrics log group. Every secret
  reaches containers through Secrets Manager; the image bakes in [deploy/aws/config/](deploy/aws/config/)
  (config and policy as code), with deployment-specific values injected as `${...}` placeholders.

cdk-nag findings that are acknowledged rather than fixed, each with its reason in
[procura-stack.ts](infra/lib/procura-stack.ts): S1 (the access-log bucket itself), IAM5 (X-Ray needs `*`), ECS2
(plain environment variables are non-secret), SMG4 (static DB role passwords rotate by redeploying), COG3/COG8
(Plus plan is a cost decision), EC23 (the public ALB).

### Cognito and token exchange: what is verified and what is not

- **Supported by Cognito:** since 2026-11-12, Cognito supports RFC 8693 token exchange (Essentials and Plus
  plans). With an actor token it issues an `act` claim naming the agent, which procura's identity model already
  reads. Cognito does **not** evaluate `may_act`: deciding which agent may act for which user is left to
  procura's policy, which is where it belongs here.
- **In the stack:** the agent clients get `ExplicitAuthFlows: [ALLOW_TOKEN_EXCHANGE_DELEGATION]`, set through
  an L1 override because CDK 2.278 has no L2 support. The CloudFormation docs list the value, but the schema
  bundled with CDK 2.278 does not yet, so synth warns (acknowledged). **Unverified until deployed:** that
  CloudFormation accepts it, and that Cognito allows it on a client-credentials client.
- **Claim mapping:** Cognito puts `client_id` on user tokens too and has no `aud` on access tokens, so the
  `cognito` profile maps identity differently from Keycloak (machine token: `sub == client_id`; audience: the
  `procura-gateway/...` scope). It is covered by unit tests on Cognito-shaped tokens, not against a live pool.
- **Alternative** if Cognito's behavior turns out to differ: run Keycloak on Fargate (the local stack's IdP);
  the gateway accepts any OIDC issuer.

### Known gaps of the AWS stack

- **No gateway→upstream credentials:** how your upstream MCP servers authenticate the gateway is
  deployment-specific, so `upstreamAuth` is not configured on AWS.
- **TLS to RDS:** the gateway uses `PGSSLMODE=require`; certificate verification needs the RDS CA bundle in the
  image, which is not wired yet.
- **ALB access logs** use the per-region ELB account mapping; regions launched after August 2022 (which use a
  service principal instead) are not covered.
- **The policy references agent ids through placeholders** (Cognito generates client ids at deploy time), a
  small compromise on "policy as pure code".

## Continuous integration

[.github/workflows/ci.yml](.github/workflows/ci.yml), on every push and pull request (all actions pinned to
commit SHAs, read-only permissions, no deploy job):

| Job           | What it runs                                                                        |
| ------------- | ----------------------------------------------------------------------------------- |
| `check`       | lint, format check, typecheck, unit tests, Rego unit tests                          |
| `integration` | the full Compose stack; integration tests with the YAML engine, then again with OPA |
| `docker`      | builds the gateway, demo servers and AWS gateway images                             |
| `infra`       | `cdk synth` with cdk-nag, CDK assertion tests                                       |

## Use with Claude Code

With the stack running:

```sh
claude mcp add --transport http procura http://localhost:3000/mcp \
  --header "Authorization: Bearer $(make -s token AGENT=agent-support FOR=alice)"
```

Claude Code then sees `notes__read_note`, `customers__search`, etc., acting as `agent-support` for `alice`.
Demo tokens live 15 minutes; re-run the command to refresh. The gateway serves both current (2026-07-28) and
2025-era MCP clients.

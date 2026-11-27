# Architecture

## Components

| Component                                                                                              | Role                                                                               |
| ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------- |
| [gateway](../packages/gateway/src/)                                                                    | Fastify + MCP SDK v2: MCP server to agents, MCP client to upstreams                |
| [authn.ts](../packages/gateway/src/authn.ts)                                                           | JWT validation (jose, JWKS) and the agent/user identity mapping                    |
| [redaction.ts](../packages/gateway/src/redaction.ts)                                                   | secret and PII detectors; input block, output redaction, log and audit redaction   |
| [policy.ts](../packages/gateway/src/policy.ts), [policy-opa.ts](../packages/gateway/src/policy-opa.ts) | `PolicyEngine`: YAML (default) or OPA                                              |
| [quota.ts](../packages/gateway/src/quota.ts)                                                           | fixed-window quotas and alerts (Redis)                                             |
| [upstreams.ts](../packages/gateway/src/upstreams.ts)                                                   | one MCP client per upstream; tool aggregation and `<upstream>__<tool>` namespacing |
| [audit/](../packages/gateway/src/audit/)                                                               | append-only, hash-chained audit store (Postgres), migrations, query/verify CLI     |
| [telemetry.ts](../packages/gateway/src/telemetry.ts)                                                   | OpenTelemetry traces and metrics (OTLP)                                            |
| [demo-servers](../packages/demo-servers/src/)                                                          | `notes` and `customers` upstream MCP servers (customers holds fake PII)            |
| [demo-agent](../packages/demo-agent/src/)                                                              | token helper and the five scripted scenarios (`make demo`)                         |
| [infra](../infra/)                                                                                     | AWS CDK stack (synthesized and checked, not deployed)                              |

## The tools/call pipeline, and why this order

```
authn → input redaction → policy → quota → audit intent → upstream call → output redaction → audit
```

1. **authn first:** nothing else runs for an unknown caller. The raw token stops here.
2. **Input redaction before policy:** a secret in the input is a reason to stop regardless of who asks, and it
   must never reach a policy engine that might log its input (OPA decision logs).
3. **Policy before quota:** a denied call must not consume the user's quota, or an agent could exhaust a
   user's budget with calls it was never allowed to make.
4. **Quota before the upstream:** the point is to stop the cost before it happens.
5. **Output redaction before anything leaves the gateway,** including upstream error messages.
6. **Audit intent before the upstream:** an allowed call is recorded before it is forwarded, and not forwarded
   if that write fails, so a side effect never happens without a row.
7. **Audit last,** with the outcome. Every exit of the pipeline (deny, error, success) writes exactly one
   outcome row; an intent without one is a call whose result was lost (`make audit-verify` lists them).

Each step is a child span of the request's trace; the audit row stores the trace id.

## Identity

| Token                                          | `agentId`                    | `userId` / `userName`                    |
| ---------------------------------------------- | ---------------------------- | ---------------------------------------- |
| any profile, with an RFC 8693 `act` claim      | `act.client_id` or `act.sub` | `sub` / `preferred_username`, `username` |
| keycloak, client credentials (has `client_id`) | `client_id`                  | `null`                                   |
| keycloak, user token (token exchange)          | `azp`                        | `sub` / `preferred_username`             |
| cognito, machine token (`sub == client_id`)    | `client_id`                  | `null`                                   |
| cognito, user token                            | `client_id`                  | `sub` / `username`                       |

`userId === null` means the agent acts on its own behalf; policies tell the two apart with `users: none` and
`users: any`.

## Audit row

`id, occurred_at, event_type (tool_call | policy_reload | quota_alert), trace_id, request_id, agent_id,
user_id, user_name, token_id, upstream, tool, decision (allow | deny | error), policy_rule_id, policy_version,
reason, input_redacted, input_hash (HMAC), output_redacted (≤ 4 KB), outcome (success | error), error_code,
latency_ms, quota_remaining, prev_hash, row_hash`.

`policy_rule_id` also names non-policy deciders: `redaction:<detector>`, `quota:<rule>`.

## Decisions

See the [ADRs](adr/): policy engine, identity provider, audit store, MCP revision and SDK, fail closed.

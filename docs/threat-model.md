# procura threat model

What procura defends against, how, and where it stops. Each mitigation names the code that implements it and
the test that proves it; each gap is something procura does **not** do today.

**Assets:** the tools behind the gateway and what they can change; the data they return (customer PII); the
credentials of agents, users and the gateway; the audit trail as evidence; the operator's budget.

**Trust boundaries:** agent ↔ gateway (untrusted caller, authenticated by token); gateway ↔ upstream MCP
servers (the gateway's own credentials); gateway ↔ IdP, policy engine, Postgres, Redis (trusted
infrastructure); tool outputs (untrusted content, even from trusted servers).

---

## 1. Prompt injection through tool outputs

A tool returns text written by an attacker (a customer note, a web page, an email) that tells the model to do
something else: call a delete tool, exfiltrate data through another tool's arguments.

**Mitigations**

- procura does not try to spot injected instructions. It **limits what an injected instruction can achieve**:
  every call is re-authorized on its own, so an injected `delete` still needs a policy allowing it for this
  agent and this user ([policy.ts](../packages/gateway/src/policy.ts)); writes without a human user are denied
  in the demo policy.
- Exfiltration of secrets through arguments is blocked by input secret detection
  ([redaction.ts](../packages/gateway/src/redaction.ts); demo scenario 3).
- Secrets and PII in outputs are redacted before the model sees them, so there is less for an injection to steal.
- Quotas cap how far a hijacked loop can go; the audit log shows exactly what it did.

**Gaps**

- No detection of injected instructions in outputs, and no data-flow rules ("after reading untrusted data, do not
  send email"): the policy decides per call, without memory of what the session has read.
- **Tool descriptions from upstreams are passed through unscanned** (tool poisoning): a malicious upstream can
  put instructions in its own `tools/list`.
- PII in the input is allowed by default, so a model tricked into copying PII into another tool's arguments is
  only recorded (redacted), not stopped.

## 2. Confused deputy

The gateway holds credentials for every upstream. If it acted on a request without checking who asked and for
whom, any agent could borrow the gateway's authority.

**Mitigations**

- Every call is authorized for the **(agent, user)** pair before anything is forwarded; deny by default.
- Attribution comes from the IdP, not from the agent: the user is the subject of a token the IdP issued
  through token exchange, and Keycloak only exchanges a user token that names the agent in its audience
  ([integration test](../tests/integration/stack.test.ts)).
- Upstream tokens are audience-bound: each demo server accepts only tokens for its own audience, and the gateway
  requests a separate token per upstream (`scope`), so a compromised upstream cannot replay its token at another
  ([integration test](../tests/integration/stack.test.ts)).

**Gaps**

- Upstreams see the gateway, not the user: there is no per-user identity propagation, so an upstream cannot
  enforce its own per-user authorization. All authorization for user-scoped data lives in procura's policy.
- Token isolation between upstreams depends on configuration: an upstream without `scope` gets the IdP's default
  token, and the gateway does not check which audiences it carries.
- The demo IdP lets any exchange-enabled agent act for any user whose token lists it; there is no consent step
  or `may_act` restriction in the demo realm (Keycloak's delegation feature is still a preview).

## 3. Token passthrough

Forwarding the agent's token to upstreams would let upstreams (or anyone who compromises one) reuse it, and
breaks audience isolation. The MCP spec forbids it.

**Mitigations**

- The raw token stops at authentication: handlers only receive the derived identity (`token: '[redacted]'`,
  [app.ts](../packages/gateway/src/app.ts)).
- Upstreams are called with the gateway's own client-credentials token
  ([upstream-auth.ts](../packages/gateway/src/upstream-auth.ts)), and the demo upstreams **reject agent tokens**
  (tested): passthrough would not even work by mistake.
- The gateway rejects tokens not issued for its own audience, unsigned tokens, HMAC tokens and expired ones
  ([authn.test.ts](../packages/gateway/test/authn.test.ts)); tokens in query strings are ignored.

**Gaps**

- Tokens are validated locally (JWKS), not introspected: a revoked token stays valid until it expires
  (15 minutes in the demo realm).

## 4. Over-privileged agents

An agent with more tools or broader reach than its job needs turns every mistake or injection into a bigger
incident.

**Mitigations**

- Deny by default; rules name agents, users and tools explicitly; `users: any | none` distinguishes an agent
  acting for a human from one acting alone; argument conditions narrow single tools.
- `tools/list` is filtered per identity, so the model never even sees tools it may not call (and calling one
  anyway is still denied).
- Per-(agent, user, tool) quotas bound volume.
- Policies are code: validated at load (unknown keys, typos, `default: allow` are rejected), versioned by hash,
  and the version is recorded with every decision.

**Gaps**

- OAuth scopes are not used for authorization: the policy is the only authority.
- No tooling to find unused grants (which rules never matched) or to diff the effective permissions of two
  policy versions.
- A plain `users:` entry matches `preferred_username`, which is mutable where the IdP allows it (Keycloak:
  `editUsernameAllowed`, off by default): someone renamed to `alice` gets alice's grants, and a renamed `bob` evades a
  deny on bob. `sub:<id>` entries match the stable subject and
  close this; the demo policy keeps names for readability.

## 5. Secrets leaking into logs

Tokens, keys and PII end up in logs, traces and audit rows, which are copied widely and kept for a long time.

**Mitigations**

- Every log line goes through the redactor (pino `logMethod` hook): messages, nested objects, errors.
- The `Authorization` header is redacted; **query strings are never logged** (a test caught a token leaking
  through a logged URL during development).
- Spans carry identifiers and decisions only: never payloads, tokens or error messages.
- The audit log stores redacted copies of inputs and outputs (output capped at 4 KB) and an HMAC of the input,
  not a plain hash (low-entropy inputs cannot be brute-forced).
- Upstream error messages are redacted before they reach the client.

**Gaps**

- Detection is pattern-based: secrets without a known shape (a random password, a key without a known prefix)
  and PII in local formats (national phone numbers, names) are not caught.
- What upstream servers log is outside procura's control.

## 6. Audit log tampering

Someone with database access edits or deletes rows to hide what an agent did.

**Mitigations**

- The gateway connects with a role that can only `INSERT` and `SELECT`; the query CLI with a `SELECT`-only role
  ([migration](../packages/gateway/src/audit/migrations/001_audit_events.sql)).
- Triggers block `UPDATE`, `DELETE` and `TRUNCATE` even for the owner.
- A **hash chain** over every row: editing, deleting, inserting or reordering rows makes `make audit-verify`
  fail, even if the attacker recomputes the edited row's hash (tested against the real database).
- Policy loads, reloads and rejected reloads are audited too.

**Gaps**

- **The chain is not anchored outside the database.** An owner who disables the triggers can rewrite every row
  from the edit onward and recompute a consistent chain, and deleting the newest rows is undetectable. Keep the
  head hash printed by `make audit-verify` somewhere the database owner cannot write (a ticket, a signed log,
  object lock storage) and pass it back with `--expect-head`: verification then fails if the rows up to that head were
  rewritten or truncated. Rows added after the last saved head stay uncovered, and saving it is up to the operator.
- An allowed call is recorded twice: a `tool_call_intent` row before it is forwarded (if that write fails, the
  call is denied), and the outcome row after. If Postgres fails in between, the side effect happened and only
  the intent records it: who, for whom, which tool and input, but not the result. `make audit-verify` lists
  such calls (test: `packages/gateway/test/gateway.test.ts`, "fails the call without forwarding it").

## 7. Denial of wallet

A runaway agent loop, or an injected one, calls expensive tools without end.

**Mitigations**

- Fixed-window quotas per (rule, agent, user, tool) in Redis; the tightest matching rule wins.
- Alerts at 80% and 100%, once per window: log line, `quota_alert` audit row, optional webhook.
- Only calls the policy allowed are counted, so an agent cannot burn a user's quota with denied calls.
- If Redis is down, quota-covered calls are denied (fail closed).

**Gaps**

- Quotas count calls, not cost (tokens, compute, money).
- Fixed windows allow up to twice the limit across a window edge.
- `tools/list` and unauthenticated requests are not rate-limited (an HTTP-level rate limiter belongs in front).

---

## Other threats handled

| Threat                                   | Mitigation                                                                                 |
| ---------------------------------------- | ------------------------------------------------------------------------------------------ |
| DNS rebinding against a local gateway    | `Host` and `Origin` allowlists on `/mcp` (gateway and demo servers)                        |
| ReDoS through policy regexes             | policy regexes never run on strings over 8 KB; that case fails closed                      |
| Policy engine outage (OPA down or wrong) | every evaluation error denies the call, audited as `decision = error`                      |
| Policy file broken by an edit            | refused at startup; on hot reload the last good policy stays, and the rejection is audited |
| Audit store outage                       | the call fails with an error; nothing is answered without trying to record it              |

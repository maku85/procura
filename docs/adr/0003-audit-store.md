# ADR 0003: PostgreSQL, append-only, hash-chained

**Status:** accepted (M4)

## Context

The audit log is procura's evidence: who did what, for whom, decided by which rule. It must survive the
people who might want to change it, and be queryable by agent, user and time.

## Decision

- One table, `audit_events`, in PostgreSQL. One row per tool call (allowed, denied or failed) and per policy or
  quota event, plus a `tool_call_intent` row written before an allowed call is forwarded (no forward without
  it), so a call whose outcome row is lost still leaves a trace.
- **Append-only by privilege:** the gateway's role has `INSERT` + `SELECT`; the auditor's role `SELECT`;
  migrations run as the owner in a separate step. Triggers block `UPDATE`, `DELETE`, `TRUNCATE` even for the owner.
- **Tamper-evident by hash chain:** `row_hash = sha256(prev_hash + canonical row)`, appends serialized with an
  advisory lock; `procura audit verify` recomputes it.
- **No raw payloads:** redacted copies and an HMAC of the input.

## Consequences

- Edits, deletions and reordering are detectable; truncating the newest rows, or rewriting the whole tail as the
  owner, is not, unless the head hash is kept elsewhere
  (`procura audit verify --expect-head <hash>` checks it, up to the row it was saved at).
- One global lock bounds write throughput (shard chains per gateway instance to scale).
- Rejected alternatives: an append-only object store (harder to query by agent/user/time); a ledger database
  (not available at zero cost locally).

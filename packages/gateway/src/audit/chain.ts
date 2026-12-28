import { createHash, createHmac } from 'node:crypto';

export type EventType = 'tool_call' | 'tool_call_intent' | 'policy_reload' | 'quota_alert';

/** One audit row. Everything but `occurredAt` and `eventType` is nullable: not every event type fills every column. */
export interface AuditEvent {
  occurredAt: string; // ISO 8601, millisecond precision (round-trips through timestamptz unchanged)
  eventType: EventType;
  traceId: string | null;
  requestId: string | null;
  agentId: string | null;
  userId: string | null;
  userName: string | null;
  tokenId: string | null;
  upstream: string | null;
  tool: string | null;
  decision: 'allow' | 'deny' | 'error' | null;
  policyRuleId: string | null;
  policyVersion: string | null;
  reason: string | null;
  inputRedacted: unknown;
  inputHash: string | null;
  outputRedacted: unknown;
  outcome: 'success' | 'error' | null;
  errorCode: string | null;
  latencyMs: number | null;
  quotaRemaining: number | null;
}

/** Column order is part of the hash format: append only, never reorder. */
export const COLUMNS = [
  ['occurredAt', 'occurred_at'],
  ['eventType', 'event_type'],
  ['traceId', 'trace_id'],
  ['requestId', 'request_id'],
  ['agentId', 'agent_id'],
  ['userId', 'user_id'],
  ['userName', 'user_name'],
  ['tokenId', 'token_id'],
  ['upstream', 'upstream'],
  ['tool', 'tool'],
  ['decision', 'decision'],
  ['policyRuleId', 'policy_rule_id'],
  ['policyVersion', 'policy_version'],
  ['reason', 'reason'],
  ['inputRedacted', 'input_redacted'],
  ['inputHash', 'input_hash'],
  ['outputRedacted', 'output_redacted'],
  ['outcome', 'outcome'],
  ['errorCode', 'error_code'],
  ['latencyMs', 'latency_ms'],
  ['quotaRemaining', 'quota_remaining'],
] as const satisfies readonly (readonly [keyof AuditEvent, string])[];

export const GENESIS_HASH = '0'.repeat(64);

/** JSON with recursively sorted keys: Postgres jsonb reorders keys, so hashes must not depend on key order. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null'; // JSON.stringify(undefined) is undefined, not a string
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(',')}}`;
}

/** row_hash = sha256(prev_hash + canonical(row)). Any edit, insertion, deletion or reordering breaks the chain. */
export function computeRowHash(prevHash: string, event: AuditEvent): string {
  return createHash('sha256')
    .update(prevHash)
    .update(canonicalJson(COLUMNS.map(([key]) => event[key])))
    .digest('hex');
}

/** Keyed hash of tool input: identifies identical inputs without being reversible by brute force. */
export const inputHash = (key: string, args: unknown) =>
  createHmac('sha256', key).update(canonicalJson(args)).digest('hex');

export interface ChainedRow {
  id: number;
  event: AuditEvent;
  prevHash: string;
  rowHash: string;
}

export type VerifyResult =
  | { ok: true; rows: number; head: string }
  | { ok: false; rows: number; brokenAtId: number; problem: string };

/**
 * Verifies rows in id order. Detects edits, deletions in the middle, insertions and reordering.
 * Cannot detect truncation of the newest rows or a consistent rewrite of the tail: see `containsHead`.
 */
export function verifyChain(rows: ChainedRow[]): VerifyResult {
  let prev = GENESIS_HASH;
  for (const [i, row] of rows.entries()) {
    if (row.prevHash !== prev)
      return {
        ok: false,
        rows: i,
        brokenAtId: row.id,
        problem: 'prev_hash does not match the previous row',
      };
    if (computeRowHash(prev, row.event) !== row.rowHash)
      return {
        ok: false,
        rows: i,
        brokenAtId: row.id,
        problem: 'row content does not match row_hash',
      };
    prev = row.rowHash;
  }
  return { ok: true, rows: rows.length, head: prev };
}

/**
 * Is a head saved earlier, outside the database, still in this (verified) chain? If not, rows up to that point were
 * rewritten or truncated. Rows added after it was saved are not covered.
 */
export const containsHead = (rows: ChainedRow[], head: string) =>
  head === GENESIS_HASH || rows.some((r) => r.rowHash === head);

const callKey = (e: AuditEvent) => `${e.requestId ?? ''}\0${e.tool ?? ''}`;

/**
 * Intents with no tool_call row for the same request and tool: calls forwarded upstream whose outcome was never
 * recorded (the gateway or Postgres failed mid-call), or that are still in flight.
 */
export function callsWithoutOutcome(rows: ChainedRow[]): ChainedRow[] {
  const done = new Set(
    rows.filter((r) => r.event.eventType === 'tool_call').map((r) => callKey(r.event)),
  );
  return rows.filter(
    (r) => r.event.eventType === 'tool_call_intent' && !done.has(callKey(r.event)),
  );
}

import { describe, expect, it } from 'vitest';
import {
  type AuditEvent,
  type ChainedRow,
  callsWithoutOutcome,
  canonicalJson,
  computeRowHash,
  containsHead,
  GENESIS_HASH,
  inputHash,
  verifyChain,
} from '../src/audit/chain.ts';

const event = (i: number, extra: Partial<AuditEvent> = {}): AuditEvent => ({
  occurredAt: new Date(Date.UTC(2026, 10, 26, 12, 0, i)).toISOString(),
  eventType: 'tool_call',
  traceId: null,
  requestId: `r${i}`,
  agentId: 'agent-support',
  userId: 'alice-uuid',
  userName: 'alice',
  tokenId: null,
  upstream: 'notes',
  tool: 'notes__read_note',
  decision: 'allow',
  policyRuleId: 'r',
  policyVersion: 'abc',
  reason: 'ok',
  inputRedacted: null,
  inputHash: 'h',
  outputRedacted: { b: 1, a: [1, { d: 2, c: 3 }] },
  outcome: 'success',
  errorCode: null,
  latencyMs: 12,
  quotaRemaining: null,
  ...extra,
});

function chain(n: number): ChainedRow[] {
  const rows: ChainedRow[] = [];
  let prev = GENESIS_HASH;
  for (let i = 1; i <= n; i++) {
    const e = event(i);
    const rowHash = computeRowHash(prev, e);
    rows.push({ id: i, event: e, prevHash: prev, rowHash });
    prev = rowHash;
  }
  return rows;
}

describe('canonicalJson', () => {
  it('is independent of key order (jsonb reorders keys)', () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: [3, { f: 1, e: 2 }] } })).toBe(
      canonicalJson({ a: { c: [3, { e: 2, f: 1 }], d: 2 }, b: 1 }),
    );
    expect(canonicalJson({ b: 1, a: null })).toBe('{"a":null,"b":1}');
  });
});

describe('inputHash', () => {
  it('is keyed: the same input hashes differently under another key, and is key-order independent', () => {
    expect(inputHash('k1', { a: 1, b: 2 })).toBe(inputHash('k1', { b: 2, a: 1 }));
    expect(inputHash('k1', { a: 1 })).not.toBe(inputHash('k2', { a: 1 }));
  });
});

describe('verifyChain', () => {
  it('accepts an intact chain and an empty one', () => {
    expect(verifyChain(chain(5))).toMatchObject({ ok: true, rows: 5 });
    expect(verifyChain([])).toEqual({ ok: true, rows: 0, head: GENESIS_HASH });
  });

  it('accepts jsonb read back with different key order', () => {
    const rows = chain(2);
    rows[0] = {
      ...rows[0]!,
      event: { ...rows[0]!.event, outputRedacted: { a: [1, { c: 3, d: 2 }], b: 1 } },
    };
    expect(verifyChain(rows).ok).toBe(true);
  });

  it('detects an edited field', () => {
    const rows = chain(5);
    rows[2] = { ...rows[2]!, event: { ...rows[2]!.event, decision: 'deny' } };
    expect(verifyChain(rows)).toMatchObject({
      ok: false,
      brokenAtId: 3,
      problem: 'row content does not match row_hash',
    });
  });

  it('detects an edit even when the attacker recomputes that row hash', () => {
    const rows = chain(5);
    const forged = { ...rows[2]!.event, userName: 'bob' };
    rows[2] = { ...rows[2]!, event: forged, rowHash: computeRowHash(rows[2]!.prevHash, forged) };
    expect(verifyChain(rows)).toMatchObject({ ok: false, brokenAtId: 4 });
  });

  it('detects a deleted row in the middle', () => {
    const rows = chain(5);
    rows.splice(1, 1);
    expect(verifyChain(rows)).toMatchObject({ ok: false, brokenAtId: 3 });
  });

  it('detects reordering', () => {
    const rows = chain(4);
    [rows[1], rows[2]] = [rows[2]!, rows[1]!];
    expect(verifyChain(rows).ok).toBe(false);
  });

  it('cannot detect truncation of the newest rows (documented limit): the head changes instead', () => {
    const full = verifyChain(chain(5));
    const truncated = verifyChain(chain(5).slice(0, 3));
    expect(truncated.ok).toBe(true);
    expect(full.ok && truncated.ok && full.head !== truncated.head).toBe(true);
  });
});

describe('containsHead', () => {
  const saved = chain(3)[2]!.rowHash;

  it('finds a head saved earlier after the log has grown, and the head of an empty log', () => {
    expect(containsHead(chain(5), saved)).toBe(true);
    expect(containsHead(chain(5), GENESIS_HASH)).toBe(true);
  });

  it('detects truncation and a consistent rewrite, which verifyChain alone accepts', () => {
    const truncated = chain(5).slice(0, 2);
    let prev = GENESIS_HASH;
    const rewritten = chain(5).map((r) => {
      const e = r.id === 2 ? { ...r.event, userName: 'mallory' } : r.event;
      const row = { ...r, event: e, prevHash: prev, rowHash: computeRowHash(prev, e) };
      prev = row.rowHash;
      return row;
    });
    for (const rows of [truncated, rewritten]) {
      expect(verifyChain(rows).ok).toBe(true);
      expect(containsHead(rows, saved)).toBe(false);
    }
  });
});

describe('callsWithoutOutcome', () => {
  it('finds intents with no tool_call row for the same request and tool', () => {
    const row = (id: number, e: Partial<AuditEvent>): ChainedRow => ({
      id,
      event: event(id, e),
      prevHash: '',
      rowHash: '',
    });
    const rows = [
      row(1, { eventType: 'tool_call_intent', requestId: 'a', outcome: null }),
      row(2, { eventType: 'tool_call', requestId: 'a' }),
      row(3, { eventType: 'tool_call_intent', requestId: 'b', outcome: null }), // outcome lost
      row(4, { eventType: 'tool_call', requestId: 'c' }), // denied: no intent, nothing missing
    ];
    expect(callsWithoutOutcome(rows).map((r) => r.id)).toEqual([3]);
  });
});

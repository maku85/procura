import { describe, expect, it } from 'vitest';
import type { Identity } from '../src/authn.ts';
import { MemoryQuotaStore, QuotaSchema, type QuotaStore, Quotas } from '../src/quota.ts';

const id = (agentId: string, userName: string | null = null): Identity => ({
  agentId,
  userId: userName && `${userName}-uuid`,
  userName,
  scopes: [],
  tokenId: null,
  expiresAt: 0,
});
const T0 = Date.UTC(2026, 10, 27, 10, 0, 0); // aligned to a minute boundary

function setup(rules: unknown[]) {
  let now = T0;
  const clock = { now: () => now, advance: (ms: number) => (now += ms) };
  const store = new MemoryQuotaStore(clock.now);
  return { quotas: new Quotas(QuotaSchema.parse({ rules }), store, clock.now), clock, store };
}
const search = {
  id: 'search',
  agents: ['agent-support'],
  users: 'any',
  tools: ['customers__search'],
  limit: 5,
  window: '1m',
};
const alice = id('agent-support', 'alice');

describe('Quotas', () => {
  it('scenario 4: alert at 80% and 100%, deny past the limit, with a clear reason', async () => {
    const { quotas } = setup([search]);
    const results = [];
    for (let i = 0; i < 6; i++) results.push(await quotas.consume(alice, 'customers__search'));
    expect(results.map((r) => r.allowed)).toEqual([true, true, true, true, true, false]);
    expect(results.map((r) => r.remaining)).toEqual([4, 3, 2, 1, 0, 0]);
    expect(results.map((r) => r.alerts.map((a) => a.threshold))).toEqual([
      [],
      [],
      [],
      [80],
      [100],
      [],
    ]);
    expect(results[5]).toMatchObject({
      ruleId: 'search',
      reason: 'Quota exceeded: 5 calls per 1m (quota search); resets at 2026-11-27T10:01:00.000Z',
    });
  });

  it('alerts fire once per window and counters reset in the next window', async () => {
    const { quotas, clock } = setup([search]);
    for (let i = 0; i < 7; i++) await quotas.consume(alice, 'customers__search');
    clock.advance(60_000);
    const fresh = await quotas.consume(alice, 'customers__search');
    expect(fresh).toMatchObject({ allowed: true, remaining: 4, alerts: [] });
  });

  it('a limit of 1 raises both alerts on the first call', async () => {
    const { quotas } = setup([{ ...search, limit: 1 }]);
    expect(
      (await quotas.consume(alice, 'customers__search')).alerts.map((a) => a.threshold),
    ).toEqual([80, 100]);
    expect((await quotas.consume(alice, 'customers__search')).allowed).toBe(false);
  });

  it('counts each (agent, user, tool) separately', async () => {
    const { quotas } = setup([{ ...search, limit: 1, tools: ['customers__*'] }]);
    expect((await quotas.consume(alice, 'customers__search')).allowed).toBe(true);
    expect((await quotas.consume(id('agent-support', 'bob'), 'customers__search')).allowed).toBe(
      true,
    );
    expect((await quotas.consume(alice, 'customers__get_customer')).allowed).toBe(true);
    expect((await quotas.consume(alice, 'customers__search')).allowed).toBe(false);
  });

  it('matches agents and users like policies; omitted users means everyone', async () => {
    const { quotas } = setup([
      { id: 'alone', agents: 'any', users: 'none', tools: ['*'], limit: 1, window: '1h' },
      { id: 'all', agents: ['agent-ops'], tools: ['notes__*'], limit: 10, window: '1d' },
    ]);
    expect((await quotas.consume(alice, 'notes__read_note')).remaining).toBeNull(); // no rule matches
    expect((await quotas.consume(id('agent-ops', 'bob'), 'notes__read_note')).remaining).toBe(9);
    expect((await quotas.consume(id('agent-ops'), 'notes__read_note')).remaining).toBe(0); // both match: tightest
  });

  it('the tightest matching rule decides', async () => {
    const { quotas } = setup([search, { ...search, id: 'burst', limit: 2, window: '10s' }]);
    await quotas.consume(alice, 'customers__search');
    await quotas.consume(alice, 'customers__search');
    expect(await quotas.consume(alice, 'customers__search')).toMatchObject({
      allowed: false,
      ruleId: 'burst',
    });
  });

  it('propagates store failures so the gateway can fail closed', async () => {
    const broken: QuotaStore = {
      increment: () => Promise.reject(new Error('redis down')),
      setOnce: () => Promise.reject(new Error('redis down')),
    };
    const quotas = new Quotas(QuotaSchema.parse({ rules: [search] }), broken);
    await expect(quotas.consume(alice, 'customers__search')).rejects.toThrow('redis down');
    // ...but a tool no rule covers never touches the store.
    expect((await quotas.consume(alice, 'notes__read_note')).allowed).toBe(true);
  });

  it.each([
    ['a bad window', { ...search, window: '1 minute' }],
    ['a zero limit', { ...search, limit: 0 }],
    ['an unknown key', { ...search, burst: 3 }],
  ])('config rejects %s', (_label, rule) => {
    expect(() => QuotaSchema.parse({ rules: [rule] })).toThrow();
  });
  it('config rejects duplicate ids and a bad webhook URL', () => {
    expect(() => QuotaSchema.parse({ rules: [search, search] })).toThrow();
    expect(() => QuotaSchema.parse({ alertWebhook: 'not a url', rules: [] })).toThrow();
  });
});

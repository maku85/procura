import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Identity } from '../src/authn.ts';
import { YamlPolicyEngine } from '../src/policy.ts';

const id = (agentId: string, userName: string | null = null): Identity => ({
  agentId,
  userId: userName && `${userName}-uuid`,
  userName,
  scopes: [],
  tokenId: null,
  expiresAt: 0,
});
const policy = (rules: string) => new YamlPolicyEngine(`version: 1\ndefault: deny\nrules:\n${rules}`);

describe('policy validation (fails closed at load time)', () => {
  it.each([
    ['wrong version', 'version: 2\ndefault: deny\nrules: []'],
    ['default allow', 'version: 1\ndefault: allow\nrules: []'],
    ['unknown top-level key', 'version: 1\ndefault: deny\nrules: []\nextra: 1'],
    ['not yaml', '{ nope'],
    ['empty file', ''],
  ])('rejects %s', (_label, source) => {
    expect(() => new YamlPolicyEngine(source)).toThrow();
  });

  const base = `  - id: r1\n    agents: any\n    users: any\n    tools: ['x__*']\n    effect: allow\n`;
  it.each([
    ['unknown rule key (typo)', `${base}    user: none\n`],
    ['duplicate rule ids', base + base],
    ['invalid regex', `${base}    args: { a: { matches: '([' } }\n`],
    ['two operators in one condition', `${base}    args: { a: { equals: 1, in: [1] } }\n`],
    ['empty tools', `  - id: r1\n    agents: any\n    users: any\n    tools: []\n    effect: allow\n`],
    ['missing users', `  - id: r1\n    agents: any\n    tools: ['*']\n    effect: allow\n`],
    ['bad effect', `  - id: r1\n    agents: any\n    users: any\n    tools: ['*']\n    effect: maybe\n`],
  ])('rejects %s', (_label, rules) => {
    expect(() => policy(rules)).toThrow();
  });

  it('versions policies by content hash', () => {
    expect(policy(base).version).toMatch(/^[0-9a-f]{12}$/);
    expect(policy(base).version).not.toBe(policy(base.replace('r1', 'r2')).version);
  });
});

describe('evaluation', () => {
  it('denies by default with an explicit reason', async () => {
    expect(
      await new YamlPolicyEngine('version: 1\ndefault: deny\nrules: []').evaluate({
        identity: id('a'),
        tool: 'x__y',
        args: {},
      }),
    ).toEqual({
      effect: 'deny',
      ruleId: null,
      reason: 'no rule allows this call (default deny)',
    });
  });

  it('deny overrides allow regardless of rule order', async () => {
    const allow = `  - id: allow-all\n    agents: any\n    users: none\n    tools: ['*']\n    effect: allow\n`;
    const deny = `  - id: no-delete\n    agents: any\n    users: none\n    tools: ['*__delete_*']\n    effect: deny\n`;
    for (const p of [policy(allow + deny), policy(deny + allow)]) {
      expect(await p.evaluate({ identity: id('a'), tool: 'notes__delete_note', args: {} })).toMatchObject({
        effect: 'deny',
        ruleId: 'no-delete',
        reason: 'denied by rule no-delete',
      });
      expect((await p.evaluate({ identity: id('a'), tool: 'notes__read_note', args: {} })).effect).toBe(
        'allow',
      );
    }
  });

  it('globs anchor to the whole name and treat other characters literally', async () => {
    const p = policy(
      `  - id: r\n    agents: any\n    users: none\n    tools: ['*__create_*', 'a.b__x']\n    effect: allow\n`,
    );
    const allowed = async (tool: string) =>
      (await p.evaluate({ identity: id('a'), tool, args: {} })).effect === 'allow';
    expect(await allowed('notes__create_note')).toBe(true);
    expect(await allowed('notes__recreate_note')).toBe(false);
    expect(await allowed('notes__create_note_extra__')).toBe(true); // `*` is greedy by design
    expect(await allowed('a.b__x')).toBe(true);
    expect(await allowed('aXb__x')).toBe(false);
  });

  it('matches agents exactly', async () => {
    const p = policy(
      `  - id: r\n    agents: [agent-support]\n    users: none\n    tools: ['*']\n    effect: allow\n`,
    );
    expect((await p.evaluate({ identity: id('agent-support'), tool: 'x__y', args: {} })).effect).toBe(
      'allow',
    );
    expect((await p.evaluate({ identity: id('agent-support-2'), tool: 'x__y', args: {} })).effect).toBe(
      'deny',
    );
  });

  it('users: any requires a user, none forbids one, a list matches usernames', async () => {
    const p = (users: string) =>
      policy(`  - id: r\n    agents: any\n    users: ${users}\n    tools: ['*']\n    effect: allow\n`);
    const effect = async (users: string, identity: Identity) =>
      (await p(users).evaluate({ identity, tool: 'x__y', args: {} })).effect;
    expect(await effect('any', id('a', 'alice'))).toBe('allow');
    expect(await effect('any', id('a'))).toBe('deny');
    expect(await effect('none', id('a'))).toBe('allow');
    expect(await effect('none', id('a', 'alice'))).toBe('deny');
    expect(await effect('[alice]', id('a', 'alice'))).toBe('allow');
    expect(await effect('[alice]', id('a', 'bob'))).toBe('deny');
    expect(await effect('[alice]', id('a'))).toBe('deny');
  });

  describe('argument conditions', () => {
    const p = policy(
      `  - id: r\n    agents: any\n    users: none\n    tools: ['*']\n    args:\n      id: { in: [c1, c2] }\n      q: { matches: '^[a-z]+$' }\n      n: { equals: 3 }\n    effect: allow\n`,
    );
    const effect = async (args: Record<string, unknown>) =>
      (await p.evaluate({ identity: id('a'), tool: 'x__y', args })).effect;
    it('allows only when every condition holds', async () => {
      expect(await effect({ id: 'c1', q: 'abc', n: 3 })).toBe('allow');
      expect(await effect({ id: 'c9', q: 'abc', n: 3 })).toBe('deny');
      expect(await effect({ id: 'c1', q: 'ABC', n: 3 })).toBe('deny');
      expect(await effect({ id: 'c1', q: 'abc', n: '3' })).toBe('deny'); // no type coercion
    });
    it('a missing argument or a non-string for matches never satisfies a condition', async () => {
      expect(await effect({ q: 'abc', n: 3 })).toBe('deny');
      expect(await effect({ id: 'c1', q: ['abc'], n: 3 })).toBe('deny');
    });
  });

  it('policy regexes never run on oversized strings, and that fails closed both ways (ReDoS bound)', async () => {
    const long = 'a'.repeat(8193);
    const allow = policy(
      `  - id: r\n    agents: any\n    users: none\n    tools: ['*']\n    args: { q: { matches: '^a+$' } }\n    effect: allow\n`,
    );
    expect((await allow.evaluate({ identity: id('a'), tool: 'x__y', args: { q: long } })).effect).toBe(
      'deny',
    );
    const deny = policy(
      `  - id: all\n    agents: any\n    users: none\n    tools: ['*']\n    effect: allow\n` +
        `  - id: r\n    agents: any\n    users: none\n    tools: ['*']\n    args: { q: { matches: '^b' } }\n    effect: deny\n`,
    );
    expect((await deny.evaluate({ identity: id('a'), tool: 'x__y', args: { q: long } })).ruleId).toBe('r');
    expect((await deny.evaluate({ identity: id('a'), tool: 'x__y', args: { q: 'a' } })).ruleId).toBe('all');
  });

  it('listing mode: conditional allows show the tool, conditional denies do not hide it', async () => {
    const p = policy(
      `  - id: allow-get\n    agents: any\n    users: none\n    tools: ['c__get']\n    args: { id: { equals: c1 } }\n    effect: allow\n` +
        `  - id: allow-all\n    agents: any\n    users: none\n    tools: ['n__*']\n    effect: allow\n` +
        `  - id: deny-some\n    agents: any\n    users: none\n    tools: ['n__*']\n    args: { id: { equals: x } }\n    effect: deny\n`,
    );
    expect((await p.evaluate({ identity: id('a'), tool: 'c__get' })).effect).toBe('allow');
    expect((await p.evaluate({ identity: id('a'), tool: 'n__read' })).effect).toBe('allow');
    // ...but a real call is still checked against the conditions.
    expect((await p.evaluate({ identity: id('a'), tool: 'c__get', args: {} })).effect).toBe('deny');
    expect((await p.evaluate({ identity: id('a'), tool: 'n__read', args: { id: 'x' } })).effect).toBe('deny');
  });
});

describe('shipped demo policy', () => {
  const demo = new YamlPolicyEngine(
    readFileSync(new URL('../../../deploy/local/config/policy.yaml', import.meta.url), 'utf8'),
  );
  const decide = (identity: Identity, tool: string, args: Record<string, unknown> = {}) =>
    demo.evaluate({ identity, tool, args });

  it.each([
    [
      'agent-support for alice reads a customer',
      id('agent-support', 'alice'),
      'customers__get_customer',
      { id: 'c1' },
      'allow',
      'support-agent-reads-customers',
    ],
    [
      'agent-support alone deletes a note',
      id('agent-support'),
      'notes__delete_note',
      { id: 'n1' },
      'deny',
      'no-writes-without-user',
    ],
    [
      'agent-ops for bob creates a note',
      id('agent-ops', 'bob'),
      'notes__create_note',
      {},
      'allow',
      'agents-manage-notes-for-users',
    ],
    [
      'agent-ops alone reads a note',
      id('agent-ops'),
      'notes__read_note',
      { id: 'n1' },
      'allow',
      'agents-read-notes-alone',
    ],
    [
      'agent-ops for alice reads customers',
      id('agent-ops', 'alice'),
      'customers__search',
      { query: 'a' },
      'deny',
      null,
    ],
    [
      'agent-support for bob reads customers',
      id('agent-support', 'bob'),
      'customers__search',
      { query: 'a' },
      'deny',
      'bob-no-customer-data',
    ],
    [
      'agent-support for alice reads c3',
      id('agent-support', 'alice'),
      'customers__get_customer',
      { id: 'c3' },
      'deny',
      'restricted-customer',
    ],
    ['unknown agent', id('agent-x', 'alice'), 'notes__read_note', { id: 'n1' }, 'deny', null],
  ] as const)('%s', async (_label, identity, tool, args, effect, ruleId) => {
    expect(await decide(identity, tool, args)).toMatchObject({ effect, ruleId });
  });

  it('carries the human-readable reason from the policy', async () => {
    expect((await decide(id('agent-support'), 'notes__delete_note')).reason).toBe(
      'Write operations require a delegated human user',
    );
  });
});

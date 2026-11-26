import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { FastifyBaseLogger } from 'fastify';
import { PolicyStore } from '../src/policy-store.ts';
import type { Identity } from '../src/authn.ts';

const identity: Identity = {
  agentId: 'a',
  userId: null,
  userName: null,
  scopes: [],
  tokenId: null,
  expiresAt: 0,
};
const allow = (tool: string) =>
  `version: 1\ndefault: deny\nrules:\n  - id: r\n    agents: any\n    users: none\n    tools: ['${tool}']\n    effect: allow\n`;
const log = () =>
  ({ info: vi.fn(), error: vi.fn() }) as unknown as FastifyBaseLogger &
    Record<'info' | 'error', ReturnType<typeof vi.fn>>;

let store: PolicyStore | undefined;
afterEach(() => store?.close());

function setup(content: string) {
  const path = join(mkdtempSync(join(tmpdir(), 'procura-')), 'policy.yaml');
  writeFileSync(path, content);
  return path;
}

describe('PolicyStore', () => {
  it('refuses to start with an invalid policy', () => {
    expect(() => new PolicyStore(setup('version: 1\ndefault: allow\nrules: []'), log())).toThrow();
  });

  it('hot-reloads a changed file and logs the new version', async () => {
    const path = setup(allow('a__*'));
    const l = log();
    store = new PolicyStore(path, l, 20);
    const before = store.engine.version;
    writeFileSync(path, allow('b__*'));
    await vi.waitFor(() => {
      expect(store?.engine.version).not.toBe(before);
    });
    expect((await store.engine.evaluate({ identity, tool: 'b__x', args: {} })).effect).toBe('allow');
    expect(l.info).toHaveBeenCalledWith(
      expect.objectContaining({ previousVersion: before }),
      'policy reloaded',
    );
  });

  it('keeps the last good policy when the new file is invalid', async () => {
    const path = setup(allow('a__*'));
    const l = log();
    store = new PolicyStore(path, l, 20);
    const before = store.engine.version;
    writeFileSync(path, 'version: 1\ndefault: deny\nrules:\n  - id: BAD ID\n');
    await vi.waitFor(() => {
      expect(l.error).toHaveBeenCalled();
    });
    expect(store.engine.version).toBe(before);
    expect((await store.engine.evaluate({ identity, tool: 'a__x', args: {} })).effect).toBe('allow');
  });
});

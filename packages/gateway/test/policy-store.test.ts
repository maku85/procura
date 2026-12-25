import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { FastifyBaseLogger } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Identity } from '../src/authn.ts';
import { PolicyStore } from '../src/policy-store.ts';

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
// fs.watchFile takes its first snapshot asynchronously: a write before that snapshot would go unnoticed.
const watcherReady = () => new Promise((r) => setTimeout(r, 100));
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

  it('reports the startup load, a reload and a rejected reload to onChange (for the audit trail)', async () => {
    const path = setup(allow('a__*'));
    const onChange = vi.fn();
    store = new PolicyStore(path, log(), { pollMs: 20, onChange });
    const v1 = store.engine.version;
    expect(onChange).toHaveBeenLastCalledWith({ version: v1, previousVersion: null });
    await watcherReady();
    writeFileSync(path, allow('b__*'));
    await vi.waitFor(() => {
      expect(onChange).toHaveBeenCalledTimes(2);
    });
    const v2 = store.engine.version;
    expect(onChange).toHaveBeenLastCalledWith({ version: v2, previousVersion: v1 });
    writeFileSync(path, 'nope: [');
    await vi.waitFor(() => {
      expect(onChange).toHaveBeenCalledTimes(3);
    });
    expect(onChange).toHaveBeenLastCalledWith(
      expect.objectContaining({
        version: v2,
        previousVersion: v2,
        error: expect.any(String) as unknown,
      }),
    );
  });

  it('hot-reloads a changed file and logs the new version', async () => {
    const path = setup(allow('a__*'));
    const l = log();
    store = new PolicyStore(path, l, { pollMs: 20 });
    const before = store.engine.version;
    await watcherReady();
    writeFileSync(path, allow('b__*'));
    await vi.waitFor(() => {
      expect(store?.engine.version).not.toBe(before);
    });
    expect((await store.engine.evaluate({ identity, tool: 'b__x', args: {} })).effect).toBe(
      'allow',
    );
    expect(l.info).toHaveBeenCalledWith(
      expect.objectContaining({ previousVersion: before }),
      'policy reloaded',
    );
  });

  it('keeps the last good policy when the new file is invalid', async () => {
    const path = setup(allow('a__*'));
    const l = log();
    store = new PolicyStore(path, l, { pollMs: 20 });
    const before = store.engine.version;
    await watcherReady();
    writeFileSync(path, 'version: 1\ndefault: deny\nrules:\n  - id: BAD ID\n');
    await vi.waitFor(() => {
      expect(l.error).toHaveBeenCalled();
    });
    expect(store.engine.version).toBe(before);
    expect((await store.engine.evaluate({ identity, tool: 'a__x', args: {} })).effect).toBe(
      'allow',
    );
  });
});

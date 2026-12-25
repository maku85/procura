// Runs against the Compose stack: real Redis counters, real gateway.

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import pg from 'pg';
import { describe, expect, it } from 'vitest';
import { delegatedToken } from '../../packages/demo-agent/src/keycloak.ts';
import { RedisQuotaStore } from '../../packages/gateway/src/quota-redis.ts';

describe('RedisQuotaStore', () => {
  it('increments atomically with a TTL set once, and dedupes with setOnce', async () => {
    const store = new RedisQuotaStore('redis://localhost:6379', () => undefined);
    await store.connect();
    const key = `procura:test:${Date.now()}`;
    expect(await Promise.all([1, 2, 3, 4, 5].map(() => store.increment(key, 60)))).toEqual(
      expect.arrayContaining([1, 2, 3, 4, 5]),
    );
    expect(await store.setOnce(`${key}:alert`, 60)).toBe(true);
    expect(await store.setOnce(`${key}:alert`, 60)).toBe(false);
    await store.close();
  });

  it('startup: connect gives up after the timeout instead of hanging', async () => {
    const store = new RedisQuotaStore('redis://127.0.0.1:1', () => undefined);
    await expect(store.connect(500)).rejects.toThrow('redis not reachable within 500 ms');
    await store.close();
  });

  it('runtime: while disconnected, commands fail immediately (no offline queue), so the gateway fails closed', async () => {
    const store = new RedisQuotaStore('redis://127.0.0.1:1', () => undefined);
    store.connect(60_000).catch(() => undefined); // reconnecting in the background, as after a Redis outage
    const started = Date.now();
    await expect(store.increment('k', 60)).rejects.toThrow();
    expect(Date.now() - started).toBeLessThan(500);
    await store.close();
  });
});

describe('scenario 4: quota through the gateway', () => {
  it('agent-support for alice: alert at 80% and 100%, then denied with a reason', async () => {
    const since = new Date();
    const client = new Client({ name: 'it', version: '0.0.0' });
    const token = await delegatedToken('agent-support', 'alice');
    await client.connect(
      new StreamableHTTPClientTransport(new URL('http://localhost:3000/mcp'), {
        authProvider: { token: () => Promise.resolve(token) },
      }),
    );
    let denied = '';
    let calls = 0;
    // Earlier tests may have used part of this minute's quota; a window rollover just needs a few more calls.
    while (!denied && calls < 12) {
      const r = (await client.callTool({
        name: 'customers__search',
        arguments: { query: 'a' },
      })) as {
        isError?: boolean;
        content: { text: string }[];
      };
      calls++;
      if (!r.isError) continue;
      denied = r.content[0]!.text;
      // Used up entirely (the demo test does that), so this window's alerts are already gone: wait for the reset.
      const resetsAt = /resets at (\S+)$/.exec(denied)?.[1];
      if (calls === 1 && resetsAt) {
        await new Promise((res) =>
          setTimeout(res, Math.max(0, Date.parse(resetsAt) - Date.now()) + 200),
        );
        denied = '';
        calls = 0;
      }
    }
    await client.close();
    expect(denied).toMatch(
      /^Denied: Quota exceeded: 5 calls per 1m \(quota support-search\); resets at /,
    );

    const db = new pg.Client({
      connectionString: 'postgres://procura_auditor:auditor-db-demo@localhost:5432/procura',
    });
    await db.connect();
    const { rows } = await db.query<{ reason: string }>(
      "SELECT reason FROM audit_events WHERE event_type = 'quota_alert' AND user_name = 'alice' AND occurred_at >= $1 ORDER BY id",
      [since],
    );
    await db.end();
    expect(rows.map((r) => r.reason.split(' ')[0])).toEqual(
      expect.arrayContaining(['80%', '100%']),
    );
  }, 90_000); // may wait up to a minute for the quota window to reset
});

// Runs against the Compose stack: gateway → OTel Collector → Jaeger (traces) and Prometheus (metrics).

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import pg from 'pg';
import { describe, expect, it } from 'vitest';
import { delegatedToken } from '../../packages/demo-agent/src/keycloak.ts';

async function poll<T>(fn: () => Promise<T | undefined>, timeoutMs = 30_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await fn().catch(() => undefined);
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error('timed out');
    await new Promise((r) => setTimeout(r, 1000));
  }
}

describe('observability pipeline', () => {
  it('a tools/call appears in Jaeger under the trace id recorded in its audit row', async () => {
    const token = await delegatedToken('agent-support', 'alice');
    const client = new Client({ name: 'it', version: '0' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL('http://localhost:3000/mcp'), {
        authProvider: { token: () => Promise.resolve(token) },
      }),
    );
    await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    await client.close();

    const db = new pg.Client({
      connectionString: 'postgres://procura_auditor:auditor-db-demo@localhost:5432/procura',
    });
    await db.connect();
    const { rows } = await db.query<{ trace_id: string }>(
      "SELECT trace_id FROM audit_events WHERE tool = 'notes__read_note' AND user_name = 'alice' ORDER BY id DESC LIMIT 1",
    );
    await db.end();
    const traceId = rows[0]?.trace_id;
    expect(traceId).toMatch(/^[0-9a-f]{32}$/);

    const names = await poll(async () => {
      const res = await fetch(`http://localhost:16686/api/traces/${traceId!}`);
      if (!res.ok) return undefined;
      const body = (await res.json()) as { data: { spans: { operationName: string }[] }[] };
      const ops = body.data[0]?.spans.map((s) => s.operationName) ?? [];
      return ops.includes('audit.write') ? ops : undefined;
    });
    expect(names).toEqual(
      expect.arrayContaining([
        'mcp.request',
        'authn',
        'redaction',
        'policy',
        'quota',
        'upstream.call',
        'audit.write',
      ]),
    );
  }, 60_000); // batch span export (5 s) + collector batching

  it('gateway metrics reach Prometheus, with no user label', async () => {
    const series = await poll(async () => {
      const res = await fetch(
        `http://localhost:9090/api/v1/series?${new URLSearchParams({ 'match[]': '{__name__=~"procura_.*"}' }).toString()}`,
      );
      const body = (await res.json()) as { data: Record<string, string>[] };
      const names = new Set(body.data.map((s) => s.__name__));
      return names.has('procura_tool_calls_total') ? body.data : undefined;
    }, 45_000);
    const names = new Set(series.map((s) => s.__name__));
    expect([...names]).toEqual(
      expect.arrayContaining([
        'procura_tool_calls_total',
        'procura_upstream_duration_milliseconds_bucket',
      ]),
    );
    expect(series.find((s) => s.__name__ === 'procura_tool_calls_total')).toMatchObject({
      agent: expect.any(String) as unknown,
      tool: expect.any(String) as unknown,
      decision: expect.any(String) as unknown,
    });
    expect(series.flatMap((s) => Object.keys(s)).filter((k) => /user/i.test(k))).toEqual([]);
  }, 60_000);
});

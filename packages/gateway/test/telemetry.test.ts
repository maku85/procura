import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import type { Server as HttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Server } from '@modelcontextprotocol/server';
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  MeterProvider,
  PeriodicExportingMetricReader,
} from '@opentelemetry/sdk-metrics';
import {
  InMemorySpanExporter,
  SimpleSpanProcessor,
  TracerProvider,
} from '@opentelemetry/sdk-trace';
import { createCustomersServer } from '@procura/demo-servers/customers';
import { serve } from '@procura/demo-servers/serve';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { buildApp } from '../src/app.ts';
import { ConfigSchema } from '../src/config.ts';
import { registerGlobals } from '../src/telemetry.ts';
import { type FakeIdp, startFakeIdp } from './fake-idp.ts';
import { MemoryAuditSink } from './memory-audit.ts';

const spans = new InMemorySpanExporter();
const metricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
const reader = new PeriodicExportingMetricReader({
  exporter: metricExporter,
  exportIntervalMillis: 3_600_000,
});
registerGlobals(
  new TracerProvider({ spanProcessors: [new SimpleSpanProcessor({ exporter: spans })] }),
  new MeterProvider({ readers: [reader] }),
);

const url = (s: HttpServer) => `http://localhost:${(s.address() as AddressInfo).port}/mcp`;
let idp: FakeIdp;
let customers: HttpServer;
let echo: HttpServer;
let app: ReturnType<typeof buildApp>;
let gatewayUrl: string;
const audit = new MemoryAuditSink();

beforeAll(async () => {
  idp = await startFakeIdp();
  customers = await serve(createCustomersServer, 0, ['localhost']);
  // Returns the `_meta` it received, to check trace context propagation to upstreams.
  echo = await serve(
    () => {
      const s = new Server({ name: 'echo', version: '0' }, { capabilities: { tools: {} } });
      s.setRequestHandler('tools/list', () => ({
        tools: [{ name: 'meta', inputSchema: { type: 'object' as const } }],
      }));
      s.setRequestHandler('tools/call', (req) => ({
        content: [{ type: 'text' as const, text: JSON.stringify(req.params._meta ?? {}) }],
      }));
      return s;
    },
    0,
    ['localhost'],
  );
  const policyFile = join(mkdtempSync(join(tmpdir(), 'procura-')), 'policy.yaml');
  writeFileSync(
    policyFile,
    readFileSync(new URL('../../../deploy/local/config/policy.yaml', import.meta.url), 'utf8') +
      `\n  - id: echo\n    agents: any\n    users: any\n    tools: ['echo__*']\n    effect: allow\n`,
  );
  const config = ConfigSchema.parse({
    policy: { engine: 'yaml', file: policyFile },
    publicUrl: 'http://localhost:3000',
    auth: { issuer: idp.issuer, audience: 'procura-gateway', jwksUrl: idp.jwksUrl },
    upstreams: [
      { name: 'customers', url: url(customers) },
      { name: 'echo', url: url(echo) },
    ],
  });
  app = buildApp(config, { audit, inputHashKey: 'k', logger: false });
  await app.listen({ host: '127.0.0.1', port: 0 });
  gatewayUrl = `http://localhost:${(app.server.address() as AddressInfo).port}/mcp`;
});

afterAll(async () => {
  await app.close();
  customers.close();
  echo.close();
  idp.close();
});

async function connect(claims: Record<string, unknown>) {
  const token = await idp.sign(claims);
  const client = new Client({ name: 't', version: '0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(gatewayUrl), {
      authProvider: { token: () => Promise.resolve(token) },
    }),
  );
  return client;
}
const alice = { sub: 'alice-uuid', azp: 'agent-support', preferred_username: 'alice' };
const finished = () => spans.getFinishedSpans();
const callSpans = (traceId: string) =>
  finished().filter((s) => s.spanContext().traceId === traceId);

describe('traces', () => {
  it('one trace per tools/call with authn, redaction, policy, quota, upstream.call and audit.write spans', async () => {
    spans.reset();
    const client = await connect(alice);
    await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c1' } });
    await client.close();

    const root = finished().find(
      (s) =>
        s.name === 'mcp.request' && s.attributes['gen_ai.tool.name'] === 'customers__get_customer',
    );
    expect(root).toBeDefined();
    const trace = callSpans(root!.spanContext().traceId);
    expect(trace.map((s) => s.name).sort()).toEqual(
      [
        'audit.write', // the intent, before upstream.call
        'audit.write', // the outcome
        'authn',
        'mcp.request',
        'policy',
        'quota',
        'redaction',
        'redaction',
        'upstream.call',
      ].sort(),
    );
    // Every stage is a direct child of the request span.
    for (const s of trace.filter((x) => x !== root))
      expect(s.parentSpanContext?.spanId).toBe(root!.spanContext().spanId);
    expect(root!.attributes).toMatchObject({
      'mcp.method.name': 'tools/call',
      'procura.agent.id': 'agent-support',
      'procura.user.id': 'alice-uuid',
      'procura.decision': 'allow',
      'procura.outcome': 'success',
    });
    expect(trace.find((s) => s.name === 'policy')?.attributes).toMatchObject({
      'procura.policy.rule': 'support-agent-reads-customers',
    });
  });

  it('span attributes never carry payloads: no PII from the output, no secret from the input', async () => {
    spans.reset();
    const client = await connect(alice);
    await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c1' } });
    await client.callTool({
      name: 'customers__search',
      arguments: { query: 'AKIAIOSFODNN7EXAMPLE' },
    });
    await client.close();
    const all = JSON.stringify(finished().map((s) => [s.attributes, s.events, s.status]));
    expect(all).not.toContain('ada.rossi@example.com');
    expect(all).not.toContain('GB82WEST12345698765432');
    expect(all).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(all).toContain('aws_access_key'); // the detector name is fine
  });

  it('the audit row carries the trace id of its request', async () => {
    spans.reset();
    const client = await connect(alice);
    await client.callTool({ name: 'customers__search', arguments: { query: 'mia' } });
    await client.close();
    const root = finished().find(
      (s) => s.name === 'mcp.request' && s.attributes['gen_ai.tool.name'] === 'customers__search',
    );
    expect(audit.events.at(-1)?.traceId).toBe(root?.spanContext().traceId);
  });

  it('propagates trace context to upstreams in _meta, parented on the upstream.call span', async () => {
    spans.reset();
    const client = await connect(alice);
    const result = await client.callTool({ name: 'echo__meta', arguments: {} });
    await client.close();
    const meta = JSON.parse((result.content as { text: string }[])[0]!.text) as Record<
      string,
      string
    >;
    const upstreamSpan = finished().find((s) => s.name === 'upstream.call');
    expect(meta.traceparent).toBe(
      `00-${upstreamSpan!.spanContext().traceId}-${upstreamSpan!.spanContext().spanId}-01`,
    );
  });

  it("continues the caller's trace from request _meta.traceparent", async () => {
    spans.reset();
    const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
    const client = await connect(alice);
    await client.request({
      method: 'tools/call',
      params: {
        name: 'customers__search',
        arguments: { query: 'a' },
        _meta: { traceparent: `00-${traceId}-00f067aa0ba902b7-01` },
      },
    });
    await client.close();
    expect(callSpans(traceId).map((s) => s.name)).toContain('mcp.request');
  });

  it('a failed authentication is still traced, without the token', async () => {
    spans.reset();
    await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { host: 'localhost', authorization: 'Bearer not.a.jwt' },
      payload: {},
    });
    const authn = finished().find((s) => s.name === 'authn');
    expect(authn?.status.code).toBe(2); // ERROR
    expect(JSON.stringify(finished().map((s) => s.attributes))).not.toContain('not.a.jwt');
  });
});

describe('metrics', () => {
  it('counts calls and denials with bounded labels (no user), and records upstream latency', async () => {
    const client = await connect(alice);
    // No client here ever lists tools: the names come from the listing the gateway does at startup, in background.
    await vi.waitFor(async () => {
      await client.callTool({ name: 'customers__search', arguments: { query: 'a' } });
      await reader.forceFlush();
      expect(JSON.stringify(metricExporter.getMetrics().at(-1))).toContain(
        '"tool":"customers__search"',
      );
    });
    await client.close();
    const bob = await connect({ sub: 'bob-uuid', azp: 'agent-support', preferred_username: 'bob' });
    await bob.callTool({ name: 'customers__search', arguments: { query: 'a' } }); // denied: bob-no-customer-data
    await bob.close();
    // Caller-invented names, denied and allowed (echo__*), must not create series.
    const inventive = await connect(alice);
    await inventive.callTool({ name: 'customers__invented', arguments: {} });
    await inventive.callTool({ name: 'echo__invented', arguments: {} });
    await inventive.callTool({ name: 'invented__x', arguments: {} });
    await inventive.close();

    await reader.forceFlush();
    const all = metricExporter
      .getMetrics()
      .flatMap((rm) => rm.scopeMetrics.flatMap((sm) => sm.metrics));
    // Only attributes are inspected, so the point value type (number or histogram) does not matter here.
    const byName = (n: string): { attributes: Record<string, unknown> }[] =>
      all
        .filter((m) => m.descriptor.name === n)
        .flatMap((m) => m.dataPoints as { attributes: Record<string, unknown> }[]);

    expect(byName('procura.tool_calls')).toContainEqual(
      expect.objectContaining({
        attributes: {
          agent: 'agent-support',
          tool: 'customers__search',
          decision: 'allow',
          outcome: 'success',
        },
      }),
    );
    expect(byName('procura.denials')).toContainEqual(
      expect.objectContaining({
        attributes: { agent: 'agent-support', tool: 'customers__search', kind: 'policy' },
      }),
    );
    expect(byName('procura.upstream.duration').length).toBeGreaterThan(0);
    expect(byName('procura.denials')).toContainEqual(
      expect.objectContaining({
        attributes: { agent: 'agent-support', tool: 'unknown', kind: 'policy' },
      }),
    );
    expect(JSON.stringify(all.flatMap((m) => m.dataPoints.map((p) => p.attributes)))).not.toContain(
      'invented',
    );
    const labelKeys = new Set(
      all.flatMap((m) => m.dataPoints.flatMap((p) => Object.keys(p.attributes))),
    );
    expect([...labelKeys].filter((k) => /user/i.test(k))).toEqual([]);
  });
});

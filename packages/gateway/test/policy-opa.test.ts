import { createServer, type Server as HttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createNotesServer } from '@procura/demo-servers/notes';
import { serve } from '@procura/demo-servers/serve';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.ts';
import { ConfigSchema } from '../src/config.ts';
import { OpaPolicyEngine } from '../src/policy-opa.ts';
import { who } from './demo-policy-cases.ts';
import { type FakeIdp, startFakeIdp } from './fake-idp.ts';
import { MemoryAuditSink } from './memory-audit.ts';

/** A stand-in OPA: records requests and answers whatever the test sets. */
let reply: { status: number; body: unknown; delayMs?: number } = { status: 200, body: {} };
const requests: { url: string; body: { input: Record<string, unknown> } }[] = [];
const opa: HttpServer = createServer((req, res) => {
  let raw = '';
  req.on('data', (c: Buffer) => (raw += c.toString()));
  req.on('end', () => {
    requests.push({
      url: req.url ?? '',
      body: JSON.parse(raw) as { input: Record<string, unknown> },
    });
    setTimeout(
      () =>
        res
          .writeHead(reply.status, { 'content-type': 'application/json' })
          .end(JSON.stringify(reply.body)),
      reply.delayMs ?? 0,
    );
  });
});
let opaUrl: string;
const allow = { effect: 'allow', rule_id: 'r1', reason: 'allowed by rule r1', version: 'v7' };

beforeAll(async () => {
  await new Promise<void>((resolve) => opa.listen(0, '127.0.0.1', resolve));
  opaUrl = `http://127.0.0.1:${(opa.address() as AddressInfo).port}`;
});
afterAll(() => opa.close());
beforeEach(() => {
  requests.length = 0;
  reply = { status: 200, body: { result: allow } };
});

describe('OpaPolicyEngine', () => {
  it('sends the documented input and maps the decision, tracking the reported version', async () => {
    const engine = new OpaPolicyEngine({ url: opaUrl });
    expect(engine.version).toBe('opa:unknown');
    const d = await engine.evaluate({
      identity: who('agent-support', 'alice'),
      tool: 'notes__read_note',
      args: { id: 'n1' },
    });
    expect(d).toEqual({
      effect: 'allow',
      ruleId: 'r1',
      reason: 'allowed by rule r1',
      version: 'v7',
    });
    expect(engine.version).toBe('v7');
    expect(requests[0]).toEqual({
      url: '/v1/data/procura/decision',
      body: {
        input: {
          identity: {
            agentId: 'agent-support',
            userId: 'alice-uuid',
            userName: 'alice',
            scopes: [],
          },
          tool: 'notes__read_note',
          args: { id: 'n1' },
          listing: false,
        },
      },
    });
  });

  it('marks listing requests and sends args as null', async () => {
    await new OpaPolicyEngine({ url: opaUrl }).evaluate({ identity: who('a'), tool: 'x__y' });
    expect(requests[0]?.body.input).toMatchObject({ listing: true, args: null });
  });

  it.each([
    ['an HTTP error', { status: 500, body: { code: 'internal_error' } }, 'OPA returned HTTP 500'],
    ['an undefined decision (policy not loaded)', { status: 200, body: {} }, 'is undefined'],
    [
      'a malformed decision',
      { status: 200, body: { result: { effect: 'yes' } } },
      'does not match',
    ],
    [
      'an allow without a version',
      { status: 200, body: { result: { ...allow, version: '' } } },
      'does not match',
    ],
    ['a bare boolean', { status: 200, body: { result: true } }, 'does not match'],
  ])('fails closed on %s', async (_label, r, message) => {
    reply = r;
    await expect(
      new OpaPolicyEngine({ url: opaUrl }).evaluate({ identity: who('a'), tool: 'x__y', args: {} }),
    ).rejects.toThrow(message);
  });

  it('fails closed on a slow OPA (timeout)', async () => {
    reply = { status: 200, body: { result: allow }, delayMs: 300 };
    await expect(
      new OpaPolicyEngine({ url: opaUrl, timeoutMs: 50 }).evaluate({
        identity: who('a'),
        tool: 'x__y',
        args: {},
      }),
    ).rejects.toThrow();
  });

  it('fails closed when OPA is unreachable', async () => {
    await expect(
      new OpaPolicyEngine({ url: 'http://127.0.0.1:1' }).evaluate({
        identity: who('a'),
        tool: 'x__y',
        args: {},
      }),
    ).rejects.toThrow();
  });
});

describe('gateway with the OPA engine', () => {
  let idp: FakeIdp;
  let notes: HttpServer;
  let app: ReturnType<typeof buildApp>;
  let client: Client;
  const audit = new MemoryAuditSink();

  beforeAll(async () => {
    idp = await startFakeIdp();
    notes = await serve(createNotesServer, 0, ['localhost']);
    const config = ConfigSchema.parse({
      policy: { engine: 'opa', url: opaUrl, timeoutMs: 200 },
      publicUrl: 'http://localhost:3000',
      auth: { issuer: idp.issuer, audience: 'procura-gateway', jwksUrl: idp.jwksUrl },
      upstreams: [
        { name: 'notes', url: `http://localhost:${(notes.address() as AddressInfo).port}/mcp` },
      ],
    });
    app = buildApp(config, { audit, inputHashKey: 'k', logger: false });
    await app.listen({ host: '127.0.0.1', port: 0 });
    const token = await idp.sign({ sub: 'sa', azp: 'agent-ops', client_id: 'agent-ops' });
    client = new Client({ name: 't', version: '0' });
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${(app.server.address() as AddressInfo).port}/mcp`),
        {
          authProvider: { token: () => Promise.resolve(token) },
        },
      ),
    );
  });
  afterAll(async () => {
    await client.close();
    await app.close();
    notes.close();
    idp.close();
  });

  it('allows when OPA allows, and audits the OPA rule and version', async () => {
    const result = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(JSON.stringify(result.content)).toContain('Welcome');
    expect(audit.events.at(-1)).toMatchObject({
      decision: 'allow',
      policyRuleId: 'r1',
      policyVersion: 'v7',
      outcome: 'success',
    });
  });

  it('OPA down: calls are denied and audited as decision = error; tools/list shows nothing', async () => {
    reply = { status: 503, body: {} };
    const result = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(result).toMatchObject({ isError: true });
    expect(JSON.stringify(result.content)).toContain('Denied: Policy engine unavailable');
    expect(audit.events.at(-1)).toMatchObject({
      decision: 'error',
      errorCode: 'policy_unavailable',
      outcome: 'error',
    });
    expect((await client.listTools()).tools).toEqual([]);
  });
});

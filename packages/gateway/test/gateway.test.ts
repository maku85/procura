import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import type { Server as HttpServer } from 'node:http';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Client as LegacyClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport as LegacyTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ProtocolError, Server } from '@modelcontextprotocol/server';
import { createCustomersServer } from '@procura/demo-servers/customers';
import { createNotesServer } from '@procura/demo-servers/notes';
import { serve } from '@procura/demo-servers/serve';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { buildApp } from '../src/app.ts';
import { ConfigSchema } from '../src/config.ts';
import { MemoryQuotaStore } from '../src/quota.ts';
import { type FakeIdp, startFakeIdp } from './fake-idp.ts';
import { MemoryAuditSink } from './memory-audit.ts';

const url = (server: HttpServer) =>
  `http://localhost:${(server.address() as AddressInfo).port}/mcp`;

let idp: FakeIdp;
let notes: HttpServer;
let customers: HttpServer;
let faulty: HttpServer;
let app: ReturnType<typeof buildApp>;
let gatewayUrl: string;
let agentToken: string;
let delegatedToken: string;
let adminToken: string;
const audit = new MemoryAuditSink();
const memoryQuotas = new MemoryQuotaStore();
let quotaStoreDown = false;
const quotaStore = {
  increment: (k: string, t: number) =>
    quotaStoreDown ? Promise.reject(new Error('redis down')) : memoryQuotas.increment(k, t),
  setOnce: (k: string, t: number) => memoryQuotas.setOnce(k, t),
};
const webhookBodies: Record<string, unknown>[] = [];
const webhook = createServer((req, res) => {
  let body = '';
  req.on('data', (c: Buffer) => (body += c.toString()));
  req.on('end', () => {
    webhookBodies.push(JSON.parse(body) as Record<string, unknown>);
    res.end();
  });
});
const logs: Record<string, unknown>[] = [];
const rawLogs: string[] = [];

async function connect(token: string): Promise<Client> {
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(gatewayUrl), {
      authProvider: { token: () => Promise.resolve(token) },
    }),
  );
  return client;
}

beforeAll(async () => {
  idp = await startFakeIdp();
  const upstreamAuth = (audience: string) => ({ issuer: idp.issuer, audience, jwks: idp.jwks });
  notes = await serve(createNotesServer, 0, ['localhost'], upstreamAuth('notes'));
  customers = await serve(createCustomersServer, 0, ['localhost'], upstreamAuth('customers'));
  // An upstream whose errors carry PII, to check they are redacted on the way back.
  faulty = await serve(
    () => {
      const server = new Server({ name: 'faulty', version: '0' }, { capabilities: { tools: {} } });
      server.setRequestHandler('tools/list', () => ({
        tools: [{ name: 'boom', inputSchema: { type: 'object' as const } }],
      }));
      server.setRequestHandler('tools/call', () => {
        throw new ProtocolError(-32602, 'no account for ada@example.com', {
          iban: 'GB82WEST12345698765432',
        });
      });
      return server;
    },
    0,
    ['localhost'],
  );
  // The shipped demo policy, plus a test-only agent allowed everything (to exercise proxying edge cases).
  const policyFile = join(mkdtempSync(join(tmpdir(), 'procura-')), 'policy.yaml');
  writeFileSync(
    policyFile,
    readFileSync(new URL('../../../deploy/local/config/policy.yaml', import.meta.url), 'utf8') +
      `\n  - id: test-admin\n    agents: [agent-admin]\n    users: any\n    tools: ['*']\n    effect: allow\n` +
      `\n  - id: test-quota\n    agents: [agent-quota]\n    users: any\n    tools: ['notes__*', 'customers__get_customer']\n    effect: allow\n` +
      `\n  - id: test-conditional\n    agents: [agent-cond]\n    users: none\n    tools: ['customers__get_customer']\n    args: { id: { equals: c1 } }\n    effect: allow\n`,
  );
  await new Promise<void>((resolve) => webhook.listen(0, '127.0.0.1', resolve));
  const config = ConfigSchema.parse({
    quotas: {
      alertWebhook: `http://127.0.0.1:${(webhook.address() as AddressInfo).port}/alerts`,
      rules: [
        {
          id: 'gets',
          agents: ['agent-quota'],
          users: 'any',
          tools: ['customers__get_customer'],
          limit: 1,
          window: '1h',
        },
        {
          id: 'reads',
          agents: ['agent-quota'],
          users: 'any',
          tools: ['notes__read_note'],
          limit: 5,
          window: '1h',
        },
      ],
    },
    policy: { engine: 'yaml', file: policyFile },
    port: 0,
    publicUrl: 'http://localhost:3000',
    auth: { issuer: idp.issuer, audience: 'procura-gateway', jwksUrl: idp.jwksUrl },
    upstreamAuth: { tokenUrl: idp.tokenUrl, clientId: 'procura-gateway', clientSecret: 's3cret' },
    upstreams: [
      { name: 'notes', url: url(notes), scope: 'upstream-notes' },
      { name: 'customers', url: url(customers), scope: 'upstream-customers' },
      { name: 'faulty', url: url(faulty) },
      { name: 'down', url: 'http://127.0.0.1:1/mcp' }, // nothing listens here
    ],
  });
  const stream = new Writable({
    write(chunk: Buffer, _enc, cb) {
      rawLogs.push(chunk.toString());
      logs.push(JSON.parse(chunk.toString()) as Record<string, unknown>);
      cb();
    },
  });
  app = buildApp(config, {
    audit,
    inputHashKey: 'test-key',
    quotaStore,
    logger: { level: 'info', stream },
  });
  await app.listen({ host: '127.0.0.1', port: 0 });
  gatewayUrl = `http://localhost:${(app.server.address() as AddressInfo).port}/mcp`;
  agentToken = await idp.sign({
    sub: 'sa-ops',
    azp: 'agent-ops',
    client_id: 'agent-ops',
    jti: 'tok-1',
  });
  delegatedToken = await idp.sign({
    sub: 'alice-uuid',
    azp: 'agent-support',
    preferred_username: 'alice',
  });
  adminToken = await idp.sign({
    sub: 'alice-uuid',
    azp: 'agent-admin',
    preferred_username: 'alice',
  });
});

afterAll(async () => {
  await app.close();
  notes.close();
  customers.close();
  faulty.close();
  webhook.close();
  idp.close();
});

const firstText = (result: unknown) =>
  (result as { content?: { text: string }[] }).content?.[0]?.text ?? '';

describe('authentication', () => {
  const metadataUrl = 'http://localhost:3000/.well-known/oauth-protected-resource/mcp';

  it('answers 401 with a resource_metadata challenge when no token is sent', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { host: 'localhost' },
      payload: {},
    });
    expect(res.statusCode).toBe(401);
    expect(res.headers['www-authenticate']).toBe(`Bearer resource_metadata="${metadataUrl}"`);
  });

  it('answers 401 invalid_token for a bad token', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { host: 'localhost', authorization: 'Bearer not.a.jwt' },
      payload: {},
    });
    expect(res.statusCode).toBe(401);
    expect(res.headers['www-authenticate']).toContain('error="invalid_token"');
  });

  it('refuses a token minted for an upstream instead of the gateway', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: {
        host: 'localhost',
        authorization: `Bearer ${await idp.sign({ sub: 'x', azp: 'y' }, { audience: 'notes' })}`,
      },
      payload: {},
    });
    expect(res.statusCode).toBe(401);
  });

  it('ignores tokens in the query string', async () => {
    const res = await app.inject({
      method: 'POST',
      url: `/mcp?access_token=${agentToken}`,
      headers: { host: 'localhost' },
      payload: {},
    });
    expect(res.statusCode).toBe(401);
  });

  it('serves RFC 9728 protected resource metadata at the path-aware and root locations', async () => {
    for (const path of [
      '/.well-known/oauth-protected-resource/mcp',
      '/.well-known/oauth-protected-resource',
    ]) {
      const res = await app.inject({ method: 'GET', url: path });
      expect(res.json()).toEqual({
        resource: 'http://localhost:3000/mcp',
        authorization_servers: [idp.issuer],
        bearer_methods_supported: ['header'],
        resource_name: 'procura MCP gateway',
      });
    }
  });

  it('never writes a raw token to the logs', () => {
    expect(rawLogs.join('')).not.toContain(agentToken);
  });
});

describe('proxying (agent allowed everything)', () => {
  let client: Client;
  beforeAll(async () => {
    client = await connect(adminToken);
  });
  afterAll(async () => {
    await client.close();
  });

  it('aggregates tools from all reachable upstreams, namespaced, in config order', async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([
      'notes__read_note',
      'notes__create_note',
      'notes__delete_note',
      'customers__get_customer',
      'customers__search',
      'faulty__boom',
    ]);
    expect(tools[0]?.inputSchema).toMatchObject({ properties: { id: { type: 'string' } } });
  });

  it('forwards calls with the gateway own credentials (upstreams only accept their own audience)', async () => {
    const note = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(firstText(note)).toContain('Welcome');
    const customer = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c2' },
    });
    expect(firstText(customer)).toContain('Luca Bianchi');
  });

  it('upstreams reject the agent token itself: passthrough would not even work', async () => {
    const res = await fetch(url(notes), {
      method: 'POST',
      headers: { authorization: `Bearer ${agentToken}`, 'content-type': 'application/json' },
      body: '{}',
    });
    expect(res.status).toBe(401);
  });

  it('requests one token per upstream, with its scope, and caches it', () => {
    const scoped = idp.tokenRequests.filter((s) => s !== '');
    expect(scoped.sort()).toEqual(['upstream-customers', 'upstream-notes']);
  });

  it('passes upstream tool errors through unchanged', async () => {
    const missing = await client.callTool({ name: 'notes__read_note', arguments: { id: 'nope' } });
    expect(missing.isError).toBe(true);
    expect(firstText(missing)).toBe('note nope not found');
  });

  it.each(['unknown__tool', 'read_note', 'notes__'])(
    'rejects unknown tool %j with invalid params',
    async (name) => {
      await expect(client.callTool({ name, arguments: {} })).rejects.toMatchObject({
        code: -32602,
      });
    },
  );

  it('reports an unreachable upstream as an internal error without hanging', async () => {
    await expect(client.callTool({ name: 'down__anything', arguments: {} })).rejects.toMatchObject({
      code: -32603,
      message: expect.stringContaining('Upstream down unavailable') as unknown,
    });
  });
});

describe('authorization (shipped demo policy)', () => {
  const names = async (token: string) => {
    const client = await connect(token);
    const { tools } = await client.listTools();
    await client.close();
    return tools.map((t) => t.name);
  };

  it('tools/list shows each identity only what its policy allows', async () => {
    expect(await names(agentToken)).toEqual(['notes__read_note']);
    expect(await names(delegatedToken)).toEqual([
      'notes__read_note',
      'notes__create_note',
      'notes__delete_note',
      'customers__get_customer', // shown: the c3 deny is conditional on arguments
      'customers__search',
    ]);
  });

  it('a denied call returns the reason and never reaches the upstream', async () => {
    const client = await connect(agentToken);
    const before = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(firstText(before)).toContain('Welcome');
    const denied = await client.callTool({ name: 'notes__delete_note', arguments: { id: 'n1' } });
    expect(denied.isError).toBe(true);
    expect(firstText(denied)).toBe(
      'Denied by policy (rule no-writes-without-user): Write operations require a delegated human user',
    );
    // n1 still exists: the delete never reached notes.
    expect(
      firstText(await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } })),
    ).toContain('Welcome');
    await client.close();
  });

  it('calling a tool hidden from tools/list is still denied (no security by obscurity)', async () => {
    const client = await connect(agentToken);
    const denied = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c1' },
    });
    expect(firstText(denied)).toBe('Denied by policy: no rule allows this call (default deny)');
    await client.close();
  });

  it('argument conditions apply to calls', async () => {
    const client = await connect(delegatedToken);
    expect(
      firstText(
        await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c1' } }),
      ),
    ).toContain('Ada');
    const held = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c3' },
    });
    expect(firstText(held)).toContain('Customer c3 is under legal hold');
    await client.close();
  });

  it('a call without arguments never satisfies a conditional allow', async () => {
    const token = await idp.sign({ sub: 'sa', azp: 'agent-cond', client_id: 'agent-cond' });
    const client = await connect(token);
    // agent-cond only has a conditional allow on customers__get_customer (notes__read_note comes from the demo policy).
    expect(await names(token)).toEqual(['notes__read_note', 'customers__get_customer']);
    const ok = await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c1' } });
    expect(firstText(ok)).toContain('Ada');
    const bare = await client.request({
      method: 'tools/call',
      params: { name: 'customers__get_customer' },
    });
    expect(bare).toMatchObject({ isError: true });
    expect(firstText(bare)).toContain('default deny');
    await client.close();
  });

  it('logs every decision with the policy version', () => {
    expect(logs).toContainEqual(
      expect.objectContaining({
        msg: 'tools/call',
        agentId: 'agent-ops',
        decision: 'deny',
        ruleId: 'no-writes-without-user',
        policyVersion: expect.stringMatching(/^[0-9a-f]{12}$/) as unknown,
      }),
    );
  });
});

describe('audit trail', () => {
  const lastCall = () => audit.events.filter((e) => e.eventType === 'tool_call').at(-1);

  it('records the policy loaded at startup', () => {
    expect(audit.events[0]).toMatchObject({
      eventType: 'policy_reload',
      reason: 'loaded at startup',
      outcome: 'success',
    });
  });

  it('records an allowed call with identity, decision, outcome, latency and a redacted copy of the input', async () => {
    const client = await connect(delegatedToken);
    await client.callTool({
      name: 'notes__create_note',
      arguments: { title: 'call ada@example.com', body: 'b' },
    });
    await client.close();
    const e = lastCall();
    expect(e).toMatchObject({
      agentId: 'agent-support',
      userId: 'alice-uuid',
      userName: 'alice',
      upstream: 'notes',
      tool: 'notes__create_note',
      decision: 'allow',
      policyRuleId: 'agents-manage-notes-for-users',
      outcome: 'success',
      errorCode: null,
      inputRedacted: { title: 'call [REDACTED:email]', body: 'b' },
      inputHash: expect.stringMatching(/^[0-9a-f]{64}$/) as unknown,
      requestId: expect.stringMatching(/^[0-9a-f-]{36}$/) as unknown,
    });
    expect(e?.latencyMs).toBeGreaterThanOrEqual(0);
    expect(JSON.stringify(e)).not.toContain('ada@example.com');
  });

  it('records a denied call with rule and reason and no outcome (never forwarded)', async () => {
    const client = await connect(agentToken);
    await client.callTool({ name: 'notes__delete_note', arguments: { id: 'n1' } });
    await client.close();
    expect(lastCall()).toMatchObject({
      agentId: 'agent-ops',
      userId: null,
      decision: 'deny',
      policyRuleId: 'no-writes-without-user',
      reason: 'Write operations require a delegated human user',
      outcome: null,
      tokenId: 'tok-1',
    });
  });

  it('records tool errors and upstream failures as error outcomes', async () => {
    const client = await connect(adminToken);
    await client.callTool({ name: 'notes__read_note', arguments: { id: 'nope' } });
    expect(lastCall()).toMatchObject({
      decision: 'allow',
      outcome: 'error',
      errorCode: 'tool_error',
    });
    await expect(client.callTool({ name: 'down__x', arguments: {} })).rejects.toThrow();
    expect(lastCall()).toMatchObject({
      tool: 'down__x',
      upstream: 'down',
      outcome: 'error',
      errorCode: '-32603',
    });
    await client.close();
  });

  it('identical inputs share an input hash, different inputs do not', async () => {
    const client = await connect(adminToken);
    const hashOf = async (id: string) => {
      await client.callTool({ name: 'notes__read_note', arguments: { id } });
      return lastCall()?.inputHash;
    };
    expect(await hashOf('n1')).toBe(await hashOf('n1'));
    expect(await hashOf('n1')).not.toBe(await hashOf('n2'));
    await client.close();
  });

  it('writes an intent before forwarding an allowed call, and the outcome after', async () => {
    const client = await connect(adminToken);
    const before = audit.events.length;
    await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    await client.close();
    const [intent, outcome] = audit.events.slice(before);
    expect(intent).toMatchObject({
      eventType: 'tool_call_intent',
      decision: 'allow',
      outcome: null,
    });
    expect(outcome).toMatchObject({ eventType: 'tool_call', outcome: 'success' });
    expect(intent?.requestId).toBe(outcome?.requestId);
    expect(intent?.inputHash).toBe(outcome?.inputHash);
  });

  it('a denied call writes no intent', async () => {
    const client = await connect(agentToken);
    const before = audit.events.length;
    await client.callTool({ name: 'notes__delete_note', arguments: { id: 'n1' } });
    await client.close();
    expect(audit.events.slice(before).map((e) => e.eventType)).toEqual(['tool_call']);
  });

  it('when the audit log cannot be written, fails the call without forwarding it', async () => {
    const client = await connect(adminToken);
    const created = await client.callTool({
      name: 'notes__create_note',
      arguments: { title: 't', body: 'b' },
    });
    const { id } = JSON.parse((created.content as { text: string }[])[0]!.text) as { id: string };
    audit.failing = true;
    try {
      await expect(
        client.callTool({ name: 'notes__delete_note', arguments: { id } }),
      ).rejects.toMatchObject({
        message: expect.stringContaining('Audit log unavailable') as unknown,
      });
    } finally {
      audit.failing = false;
    }
    const read = await client.callTool({ name: 'notes__read_note', arguments: { id } });
    expect(read.isError).toBeFalsy(); // the delete never reached the notes server
    await client.close();
  });
});

describe('redaction', () => {
  it('scenario 1: agent-support for alice reads a customer, PII redacted in the output and the audit copy', async () => {
    const client = await connect(delegatedToken);
    const result = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c1' },
    });
    await client.close();
    expect(JSON.parse(firstText(result))).toEqual({
      id: 'c1',
      name: 'Ada Rossi',
      email: '[REDACTED:email]',
      iban: '[REDACTED:iban]',
      phone: '[REDACTED:phone]',
    });
    const e = audit.events.at(-1);
    expect(e).toMatchObject({ tool: 'customers__get_customer', outcome: 'success' });
    expect(JSON.stringify(e?.outputRedacted)).toContain('[REDACTED:iban]');
    expect(JSON.stringify(e)).not.toContain('GB82WEST12345698765432');
  });

  it('scenario 3: an AWS key in the input is blocked before policy and never reaches the upstream', async () => {
    const client = await connect(
      await idp.sign({ sub: 'bob-uuid', azp: 'agent-ops', preferred_username: 'bob' }),
    );
    const key = 'AKIAIOSFODNN7EXAMPLE';
    const result = await client.callTool({
      name: 'notes__create_note',
      arguments: { title: 'creds', body: `key=${key}` },
    });
    await client.close();
    expect(result.isError).toBe(true);
    expect(firstText(result)).toBe(
      'Denied: Input contains aws_access_key: blocked by the redaction policy',
    );
    const e = audit.events.at(-1);
    expect(e).toMatchObject({
      agentId: 'agent-ops',
      userName: 'bob',
      decision: 'deny',
      policyRuleId: 'redaction:aws_access_key',
      outcome: null,
      inputRedacted: { title: 'creds', body: 'key=[REDACTED:aws_access_key]' },
    });
    expect(JSON.stringify(e)).not.toContain(key);
    expect(rawLogs.join('')).not.toContain(key);
  });

  it('upstream error messages and data are redacted before reaching the client', async () => {
    const client = await connect(adminToken);
    const err = (await client
      .callTool({ name: 'faulty__boom', arguments: {} })
      .catch((e: unknown) => e)) as ProtocolError;
    await client.close();
    expect(err.code).toBe(-32602);
    expect(err.message).toContain('no account for [REDACTED:email]');
    expect(JSON.stringify(err.data)).not.toContain('GB82WEST12345698765432');
  });

  it('PII in the input is allowed (default) but stored redacted', async () => {
    const client = await connect(delegatedToken);
    const result = await client.callTool({
      name: 'customers__search',
      arguments: { query: 'ada@example.com' },
    });
    await client.close();
    expect(result.isError).toBeFalsy();
    expect(audit.events.at(-1)?.inputRedacted).toEqual({ query: '[REDACTED:email]' });
  });

  it('redacts every log line, including messages and nested objects', () => {
    app.log.warn(
      { detail: { contact: 'mia.verdi@example.net' } },
      'leaked AKIAIOSFODNN7EXAMPLE here',
    );
    const line = rawLogs.findLast((l) => l.includes('leaked'));
    expect(line).toContain('[REDACTED:email]');
    expect(line).toContain('leaked [REDACTED:aws_access_key] here');
    expect(rawLogs.join('')).not.toContain('mia.verdi@example.net');
  });
});

describe('quotas', () => {
  it('scenario 4: alerts at 80% and 100% (log, audit, webhook), then denies with the reason', async () => {
    const client = await connect(
      await idp.sign({ sub: 'carol-uuid', azp: 'agent-quota', preferred_username: 'carol' }),
    );
    const texts: string[] = [];
    for (let i = 0; i < 6; i++)
      texts.push(
        firstText(await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } })),
      );
    await client.close();
    expect(texts.slice(0, 5).every((t) => t.includes('Welcome'))).toBe(true);
    expect(texts[5]).toMatch(/^Denied: Quota exceeded: 5 calls per 1h \(quota reads\); resets at /);

    const alerts = audit.events.filter(
      (e) => e.eventType === 'quota_alert' && e.userName === 'carol',
    );
    expect(alerts.map((e) => e.reason?.slice(0, 32))).toEqual([
      '80% of quota reads used (4/5 per',
      '100% of quota reads used (5/5 pe',
    ]);
    expect(alerts[1]).toMatchObject({
      agentId: 'agent-quota',
      tool: 'notes__read_note',
      quotaRemaining: 0,
    });
    const calls = audit.events.filter((e) => e.eventType === 'tool_call' && e.userName === 'carol');
    expect(calls.map((e) => e.quotaRemaining)).toEqual([4, 3, 2, 1, 0, 0]);
    expect(calls[5]).toMatchObject({
      decision: 'deny',
      policyRuleId: 'quota:reads',
      outcome: null,
    });
    expect(logs).toContainEqual(
      expect.objectContaining({ msg: 'quota alert', threshold: 80, ruleId: 'reads' }),
    );
    await vi.waitFor(() => {
      expect(webhookBodies.map((b) => b.threshold)).toEqual([80, 100]);
    });
    expect(webhookBodies[0]).toMatchObject({
      type: 'procura.quota_alert',
      agentId: 'agent-quota',
      userName: 'carol',
    });
  });

  it('a call denied by policy does not consume quota', async () => {
    // Quota `gets` allows ONE customers__get_customer per hour. c3 is denied by policy (legal hold) three times;
    // if denied calls consumed quota, the following c1 call would be over the limit.
    const client = await connect(
      await idp.sign({ sub: 'erin-uuid', azp: 'agent-quota', preferred_username: 'erin' }),
    );
    for (let i = 0; i < 3; i++) {
      const held = await client.callTool({
        name: 'customers__get_customer',
        arguments: { id: 'c3' },
      });
      expect(firstText(held)).toContain('legal hold');
    }
    const ok = await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c1' } });
    expect(firstText(ok)).toContain('Ada');
    expect(audit.events.at(-1)).toMatchObject({ decision: 'allow', quotaRemaining: 0 });
    const over = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c1' },
    });
    expect(firstText(over)).toContain('Quota exceeded');
    await client.close();
  });

  it('fails closed when the quota store is down', async () => {
    const client = await connect(
      await idp.sign({ sub: 'dave-uuid', azp: 'agent-quota', preferred_username: 'dave' }),
    );
    quotaStoreDown = true;
    try {
      const result = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
      expect(result.isError).toBe(true);
      expect(firstText(result)).toBe('Denied: Quota service unavailable');
      expect(audit.events.at(-1)).toMatchObject({
        decision: 'error',
        errorCode: 'quota_unavailable',
        outcome: 'error',
      });
    } finally {
      quotaStoreDown = false;
      await client.close();
    }
  });

  it('tools without a quota rule never touch the store', async () => {
    const client = await connect(delegatedToken);
    quotaStoreDown = true;
    try {
      const result = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
      expect(firstText(result)).toContain('Welcome');
    } finally {
      quotaStoreDown = false;
      await client.close();
    }
  });
});

describe('attribution', () => {
  it('logs agent-alone calls with userId null', async () => {
    const client = await connect(agentToken);
    await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    await client.close();
    expect(logs).toContainEqual(
      expect.objectContaining({
        msg: 'tools/call',
        agentId: 'agent-ops',
        userId: null,
        tool: 'notes__read_note',
      }),
    );
  });

  it('logs delegated calls with the human they act for', async () => {
    const client = await connect(delegatedToken);
    await client.callTool({ name: 'customers__search', arguments: { query: 'ada' } });
    await client.close();
    expect(logs).toContainEqual(
      expect.objectContaining({
        msg: 'tools/call',
        agentId: 'agent-support',
        userId: 'alice-uuid',
        userName: 'alice',
        tool: 'customers__search',
      }),
    );
  });
});

describe('client compatibility', () => {
  it('serves an authenticated 2025-era client (SDK v1, initialize handshake) statelessly', async () => {
    const legacy = new LegacyClient({ name: 'legacy', version: '0.0.0' });
    await legacy.connect(
      new LegacyTransport(new URL(gatewayUrl), {
        requestInit: { headers: { authorization: `Bearer ${delegatedToken}` } },
      }),
    );
    const { tools } = await legacy.listTools();
    expect(tools.map((t) => t.name)).toContain('customers__search');
    expect(
      firstText(await legacy.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } })),
    ).toContain('Welcome');
    await legacy.close();
  });
});

describe('transport hardening', () => {
  it('rejects a foreign Host header (DNS rebinding) before authentication', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { host: 'evil.example' },
      payload: {},
    });
    expect(res.statusCode).toBe(403);
  });
  it('rejects a foreign Origin', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: {
        host: 'localhost',
        origin: 'https://evil.example',
        authorization: `Bearer ${agentToken}`,
      },
      payload: {},
    });
    expect(res.statusCode).toBe(403);
  });
});

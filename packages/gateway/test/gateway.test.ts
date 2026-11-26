import type { Server as HttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Client as LegacyClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport as LegacyTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createCustomersServer } from '@procura/demo-servers/customers';
import { createNotesServer } from '@procura/demo-servers/notes';
import { serve } from '@procura/demo-servers/serve';
import { buildApp } from '../src/app.ts';
import { ConfigSchema } from '../src/config.ts';
import { startFakeIdp, type FakeIdp } from './fake-idp.ts';

const url = (server: HttpServer) => `http://localhost:${(server.address() as AddressInfo).port}/mcp`;

let idp: FakeIdp;
let notes: HttpServer;
let customers: HttpServer;
let app: ReturnType<typeof buildApp>;
let gatewayUrl: string;
let agentToken: string;
let delegatedToken: string;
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
  const config = ConfigSchema.parse({
    port: 0,
    publicUrl: 'http://localhost:3000',
    auth: { issuer: idp.issuer, audience: 'procura-gateway', jwksUrl: idp.jwksUrl },
    upstreamAuth: { tokenUrl: idp.tokenUrl, clientId: 'procura-gateway', clientSecret: 's3cret' },
    upstreams: [
      { name: 'notes', url: url(notes) },
      { name: 'customers', url: url(customers) },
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
  app = buildApp(config, { level: 'info', stream });
  await app.listen({ host: '127.0.0.1', port: 0 });
  gatewayUrl = `http://localhost:${(app.server.address() as AddressInfo).port}/mcp`;
  agentToken = await idp.sign({ sub: 'sa-ops', azp: 'agent-ops', client_id: 'agent-ops', jti: 'tok-1' });
  delegatedToken = await idp.sign({ sub: 'alice-uuid', azp: 'agent-support', preferred_username: 'alice' });
});

afterAll(async () => {
  await app.close();
  notes.close();
  customers.close();
  idp.close();
});

const firstText = (result: unknown) => (result as { content?: { text: string }[] }).content?.[0]?.text ?? '';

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

describe('proxying as an authenticated agent', () => {
  let client: Client;
  beforeAll(async () => {
    client = await connect(agentToken);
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
    ]);
    expect(tools[0]?.inputSchema).toMatchObject({ properties: { id: { type: 'string' } } });
  });

  it('forwards calls with the gateway own credentials (upstreams only accept their own audience)', async () => {
    const note = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(firstText(note)).toContain('Welcome');
    const customer = await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c2' } });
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

  it('caches the gateway upstream token', () => {
    expect(idp.tokenRequests).toBe(1);
  });

  it('passes upstream tool errors through unchanged', async () => {
    const missing = await client.callTool({ name: 'notes__read_note', arguments: { id: 'nope' } });
    expect(missing.isError).toBe(true);
    expect(firstText(missing)).toBe('note nope not found');
  });

  it.each(['unknown__tool', 'read_note', 'notes__'])(
    'rejects unknown tool %j with invalid params',
    async (name) => {
      await expect(client.callTool({ name, arguments: {} })).rejects.toMatchObject({ code: -32602 });
    },
  );

  it('reports an unreachable upstream as an internal error without hanging', async () => {
    await expect(client.callTool({ name: 'down__anything', arguments: {} })).rejects.toMatchObject({
      code: -32603,
      message: expect.stringContaining('Upstream down unavailable') as unknown,
    });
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
    expect(firstText(await legacy.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } }))).toContain(
      'Welcome',
    );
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
      headers: { host: 'localhost', origin: 'https://evil.example', authorization: `Bearer ${agentToken}` },
      payload: {},
    });
    expect(res.statusCode).toBe(403);
  });
});

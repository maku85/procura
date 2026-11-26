import type { Server as HttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Client as LegacyClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport as LegacyTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createCustomersServer } from '@procura/demo-servers/customers';
import { createNotesServer } from '@procura/demo-servers/notes';
import { serve } from '@procura/demo-servers/serve';
import { buildApp } from '../src/app.ts';
import { ConfigSchema } from '../src/config.ts';

const url = (server: HttpServer) => `http://localhost:${(server.address() as AddressInfo).port}/mcp`;

let notes: HttpServer;
let customers: HttpServer;
let app: ReturnType<typeof buildApp>;
let gatewayUrl: string;
let client: Client;

beforeAll(async () => {
  notes = await serve(createNotesServer, 0, ['localhost']);
  customers = await serve(createCustomersServer, 0, ['localhost']);
  const config = ConfigSchema.parse({
    port: 0,
    upstreams: [
      { name: 'notes', url: url(notes) },
      { name: 'customers', url: url(customers) },
      { name: 'down', url: 'http://127.0.0.1:1/mcp' }, // nothing listens here
    ],
  });
  app = buildApp(config, false);
  await app.listen({ host: '127.0.0.1', port: 0 });
  gatewayUrl = `http://localhost:${(app.server.address() as AddressInfo).port}/mcp`;
  client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(gatewayUrl)));
});

afterAll(async () => {
  await client.close();
  await app.close();
  notes.close();
  customers.close();
});

const firstText = (result: unknown) => (result as { content?: { text: string }[] }).content?.[0]?.text ?? '';

describe('gateway as transparent proxy', () => {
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

  it('forwards calls to the right upstream with the original tool name', async () => {
    const note = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(firstText(note)).toContain('Welcome');
    const customer = await client.callTool({ name: 'customers__get_customer', arguments: { id: 'c2' } });
    expect(firstText(customer)).toContain('Luca Bianchi');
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

describe('client compatibility', () => {
  it('serves a 2025-era client (SDK v1, initialize handshake) statelessly', async () => {
    const legacy = new LegacyClient({ name: 'legacy', version: '0.0.0' });
    await legacy.connect(new LegacyTransport(new URL(gatewayUrl)));
    const { tools } = await legacy.listTools();
    expect(tools.map((t) => t.name)).toContain('customers__search');
    const result = await legacy.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(firstText(result)).toContain('Welcome');
    await legacy.close();
  });
});

describe('transport hardening', () => {
  it('rejects a foreign Host header (DNS rebinding)', async () => {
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
      headers: { host: 'localhost', origin: 'https://evil.example' },
      payload: {},
    });
    expect(res.statusCode).toBe(403);
  });
});

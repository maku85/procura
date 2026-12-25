import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createCustomersServer } from '../src/customers.ts';
import { createNotesServer } from '../src/notes.ts';
import { serve } from '../src/serve.ts';

async function connect(server: Server): Promise<Client> {
  const { port } = server.address() as AddressInfo;
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`http://localhost:${port}/mcp`)));
  return client;
}

const firstText = (result: Awaited<ReturnType<Client['callTool']>>) =>
  (result.content as { type: string; text: string }[])[0]?.text ?? '';

describe('notes server over Streamable HTTP', () => {
  let server: Server;
  let client: Client;
  beforeAll(async () => {
    server = await serve(createNotesServer, 0, ['localhost']);
    client = await connect(server);
  });
  afterAll(async () => {
    await client.close();
    server.close();
  });

  it('lists read/create/delete tools', async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['create_note', 'delete_note', 'read_note']);
  });

  it('creates, reads and deletes a note across stateless requests', async () => {
    const created = JSON.parse(
      firstText(
        await client.callTool({ name: 'create_note', arguments: { title: 't', body: 'b' } }),
      ),
    ) as { id: string };
    expect(
      firstText(await client.callTool({ name: 'read_note', arguments: { id: created.id } })),
    ).toContain('"title":"t"');
    await client.callTool({ name: 'delete_note', arguments: { id: created.id } });
    const missing = await client.callTool({ name: 'read_note', arguments: { id: created.id } });
    expect(missing.isError).toBe(true);
  });
});

describe('customers server', () => {
  let server: Server;
  let client: Client;
  beforeAll(async () => {
    server = await serve(createCustomersServer, 0, ['localhost']);
    client = await connect(server);
  });
  afterAll(async () => {
    await client.close();
    server.close();
  });

  it('returns fake PII unredacted (redaction is the gateway job)', async () => {
    const text = firstText(
      await client.callTool({ name: 'get_customer', arguments: { id: 'c1' } }),
    );
    expect(text).toContain('ada.rossi@example.com');
    expect(text).toContain('GB82WEST12345698765432');
  });
});

describe('host header validation', () => {
  it('rejects an unexpected Host (DNS rebinding)', async () => {
    const server = await serve(createNotesServer, 0, ['notes']);
    const { port } = server.address() as AddressInfo;
    const res = await fetch(`http://localhost:${port}/mcp`, { method: 'POST', body: '{}' });
    expect(res.status).toBe(403);
    server.close();
  });
});

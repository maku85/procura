// Runs against the Compose stack (`make up`). Locks in the Keycloak behavior the gateway's identity model relies on.
import { describe, expect, it } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const TOKEN_URL = 'http://localhost:8080/realms/procura/protocol/openid-connect/token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

async function token(params: Record<string, string>, basicAuth?: string) {
  const res = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: basicAuth ? { authorization: `Basic ${Buffer.from(basicAuth).toString('base64')}` } : {},
    body: new URLSearchParams(params),
  });
  return { status: res.status, body: (await res.json()) as Record<string, string> };
}

const claims = (jwt: string | undefined) =>
  JSON.parse(Buffer.from(jwt?.split('.')[1] ?? '', 'base64url').toString()) as Record<string, unknown>;

const aliceToken = async () =>
  (await token({ grant_type: 'password', client_id: 'demo-login', username: 'alice', password: 'alice' }))
    .body.access_token ?? '';

describe('keycloak realm', () => {
  it('agent alone: azp is the agent and client_id marks a service account', async () => {
    const { body } = await token({
      grant_type: 'client_credentials',
      client_id: 'agent-support',
      client_secret: 'agent-support-demo-secret',
    });
    const c = claims(body.access_token);
    expect(c.azp).toBe('agent-support');
    expect(c.client_id).toBe('agent-support');
    expect(c.aud).toContain('procura-gateway');
  });

  it('agent for alice: token exchange yields sub=alice, azp=agent, aud=gateway only', async () => {
    const { status, body } = await token(
      {
        grant_type: EXCHANGE,
        subject_token: await aliceToken(),
        subject_token_type: ACCESS_TOKEN,
        audience: 'procura-gateway',
      },
      'agent-support:agent-support-demo-secret',
    );
    expect(status).toBe(200);
    const c = claims(body.access_token);
    expect(c.preferred_username).toBe('alice');
    expect(c.azp).toBe('agent-support');
    expect(c.aud).toBe('procura-gateway');
    expect(c.client_id).toBeUndefined();
  });

  it('rejects exchange from a client without standard token exchange enabled', async () => {
    const { status } = await token(
      { grant_type: EXCHANGE, subject_token: await aliceToken(), subject_token_type: ACCESS_TOKEN },
      'procura-gateway:gateway-demo-secret',
    );
    expect(status).toBe(400);
  });

  it('rejects exchange with a wrong client secret', async () => {
    const { status } = await token(
      { grant_type: EXCHANGE, subject_token: await aliceToken(), subject_token_type: ACCESS_TOKEN },
      'agent-ops:wrong',
    );
    expect(status).toBe(401);
  });
});

describe.each([
  ['notes', 3101, ['create_note', 'delete_note', 'read_note']],
  ['customers', 3102, ['get_customer', 'search']],
])('%s container', (_name, port, tools) => {
  it('serves its tools over Streamable HTTP', async () => {
    const client = new Client({ name: 'it', version: '0.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://localhost:${port}/mcp`)));
    const { tools: listed } = await client.listTools();
    expect(listed.map((t) => t.name).sort()).toEqual(tools);
    await client.close();
  });
});

describe('gateway container', () => {
  it('aggregates both upstreams and forwards calls', async () => {
    const client = new Client({ name: 'it', version: '0.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL('http://localhost:3000/mcp')));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([
      'notes__read_note',
      'notes__create_note',
      'notes__delete_note',
      'customers__get_customer',
      'customers__search',
    ]);
    const result = await client.callTool({ name: 'customers__search', arguments: { query: 'mia' } });
    expect(JSON.stringify(result.content)).toContain('Mia Verdi');
    await client.close();
  });
});

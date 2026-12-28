// Runs against the Compose stack (`make up`). Locks in the Keycloak behavior the gateway's identity model relies on.

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { describe, expect, it } from 'vitest';
import {
  agentToken,
  delegatedToken,
  tokenRequest,
  userToken,
} from '../../packages/demo-agent/src/keycloak.ts';

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const claims = (jwt: string | undefined) =>
  JSON.parse(Buffer.from(jwt?.split('.')[1] ?? '', 'base64url').toString()) as Record<
    string,
    unknown
  >;

/** The gateway's own token towards upstreams. */
async function gatewayToken(scope?: string) {
  const { body } = await tokenRequest(
    { grant_type: 'client_credentials', ...(scope && { scope }) },
    'procura-gateway:gateway-demo-secret',
  );
  return body.access_token;
}

describe('keycloak realm', () => {
  it('agent alone: azp is the agent and client_id marks a service account', async () => {
    const c = claims(await agentToken('agent-support'));
    expect(c.azp).toBe('agent-support');
    expect(c.client_id).toBe('agent-support');
    expect(c.aud).toContain('procura-gateway');
  });

  it('agent for alice: token exchange yields sub=alice, azp=agent, aud=gateway only', async () => {
    const c = claims(await delegatedToken('agent-support', 'alice'));
    expect(c.preferred_username).toBe('alice');
    expect(c.azp).toBe('agent-support');
    expect(c.aud).toBe('procura-gateway');
    expect(c.client_id).toBeUndefined();
  });

  it('gateway service account: the scope selects one upstream audience; without it there is none', async () => {
    expect(claims(await gatewayToken('upstream-notes')).aud).toBe('notes');
    expect(claims(await gatewayToken('upstream-customers')).aud).toBe('customers');
    expect(claims(await gatewayToken()).aud).toBeUndefined();
  });

  it('rejects exchange from a client without standard token exchange enabled', async () => {
    const { status } = await tokenRequest(
      {
        grant_type: EXCHANGE,
        subject_token: await userToken('alice'),
        subject_token_type: ACCESS_TOKEN,
      },
      'procura-gateway:gateway-demo-secret',
    );
    expect(status).toBe(400);
  });

  it('rejects exchange with a wrong client secret', async () => {
    const { status } = await tokenRequest(
      {
        grant_type: EXCHANGE,
        subject_token: await userToken('alice'),
        subject_token_type: ACCESS_TOKEN,
      },
      'agent-ops:wrong',
    );
    expect(status).toBe(401);
  });
});

describe.each([
  ['notes', 3101],
  ['customers', 3102],
])('%s container (upstream)', (name, port) => {
  const post = (headers: Record<string, string>) =>
    fetch(`http://localhost:${port}/mcp`, { method: 'POST', headers, body: '{}' });

  it('refuses requests without a token', async () => {
    expect((await post({})).status).toBe(401);
  });

  it("refuses the gateway's token for the other upstream", async () => {
    const other = name === 'notes' ? 'customers' : 'notes';
    const status = async (scope: string) =>
      (await post({ authorization: `Bearer ${await gatewayToken(scope)}` })).status;
    expect(await status(`upstream-${other}`)).toBe(401);
    expect(await status(`upstream-${name}`)).not.toBe(401);
  });

  it('refuses an agent token: only the gateway may call upstreams', async () => {
    expect((await post({ authorization: `Bearer ${await agentToken('agent-ops')}` })).status).toBe(
      401,
    );
  });
});

async function gatewayClient(token: string): Promise<Client> {
  const client = new Client({ name: 'it', version: '0.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://localhost:3000/mcp'), {
      authProvider: { token: () => Promise.resolve(token) },
    }),
  );
  return client;
}

describe('gateway container', () => {
  it('refuses unauthenticated requests with a protected resource metadata challenge', async () => {
    const res = await fetch('http://localhost:3000/mcp', { method: 'POST', body: '{}' });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain(
      'resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource/mcp"',
    );
    const metadata = (await (
      await fetch('http://localhost:3000/.well-known/oauth-protected-resource/mcp')
    ).json()) as Record<string, unknown>;
    expect(metadata.authorization_servers).toEqual(['http://localhost:8080/realms/procura']);
  });

  it('agent for alice: sees and calls what the policy allows, via both upstreams', async () => {
    const client = await gatewayClient(await delegatedToken('agent-support', 'alice'));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([
      'notes__read_note',
      'notes__create_note',
      'notes__delete_note',
      'customers__get_customer',
      'customers__search',
    ]);
    // get_customer, not search: search has a quota that the demo and quota tests use up
    const result = await client.callTool({
      name: 'customers__get_customer',
      arguments: { id: 'c2' },
    });
    expect(JSON.stringify(result.content)).toContain('Luca Bianchi');
    await client.close();
  });

  it('agent alone: reads allowed, writes denied with the policy reason', async () => {
    const client = await gatewayClient(await agentToken('agent-support'));
    expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['notes__read_note']);
    const read = await client.callTool({ name: 'notes__read_note', arguments: { id: 'n1' } });
    expect(JSON.stringify(read.content)).toContain('Welcome');
    const del = await client.callTool({ name: 'notes__delete_note', arguments: { id: 'n1' } });
    expect(del.isError).toBe(true);
    expect(JSON.stringify(del.content)).toContain(
      'Write operations require a delegated human user',
    );
    await client.close();
  });

  it('user-based rule: agent-support for bob cannot read customers', async () => {
    const client = await gatewayClient(await delegatedToken('agent-support', 'bob'));
    const result = await client.callTool({ name: 'customers__search', arguments: { query: 'a' } });
    expect(JSON.stringify(result.content)).toContain(
      'bob is not authorized to access customer data',
    );
    await client.close();
  });
});

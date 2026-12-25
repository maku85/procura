// How an agent obtains tokens from the local Keycloak. Demo secrets match .env.example.
const KEYCLOAK = process.env.KEYCLOAK_URL ?? 'http://localhost:8080';
const TOKEN_URL = `${KEYCLOAK}/realms/procura/protocol/openid-connect/token`;

export const AGENTS = {
  'agent-support': process.env.AGENT_SUPPORT_SECRET ?? 'agent-support-demo-secret',
  'agent-ops': process.env.AGENT_OPS_SECRET ?? 'agent-ops-demo-secret',
} as const;
export type AgentId = keyof typeof AGENTS;

export const USERS: Record<string, string> = {
  alice: process.env.ALICE_PASSWORD ?? 'alice',
  bob: process.env.BOB_PASSWORD ?? 'bob',
};

export async function tokenRequest(params: Record<string, string>, basicAuth?: string) {
  const res = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: basicAuth
      ? { authorization: `Basic ${Buffer.from(basicAuth).toString('base64')}` }
      : {},
    body: new URLSearchParams(params),
  });
  return { status: res.status, body: (await res.json()) as Record<string, string> };
}

async function accessToken(params: Record<string, string>, basicAuth?: string): Promise<string> {
  const { status, body } = await tokenRequest(params, basicAuth);
  if (status !== 200 || !body.access_token)
    throw new Error(`token request failed: ${status} ${body.error ?? ''}`);
  return body.access_token;
}

/** The agent acting on its own behalf (client credentials). */
export const agentToken = (agent: AgentId) =>
  accessToken({ grant_type: 'client_credentials' }, `${agent}:${AGENTS[agent]}`);

/**
 * DEMO ONLY: the user's own token via password grant on the `demo-login` client. A real deployment gets it from
 * a browser login (authorization code + PKCE); the password grant exists here only so the demo runs headless.
 */
export const userToken = (user: string) =>
  accessToken({
    grant_type: 'password',
    client_id: 'demo-login',
    username: user,
    password: USERS[user] ?? '',
  });

/** The agent acting for a user: RFC 8693 token exchange of the user's token, audience = the gateway. */
export async function delegatedToken(agent: AgentId, user: string): Promise<string> {
  return accessToken(
    {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: await userToken(user),
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      audience: 'procura-gateway',
    },
    `${agent}:${AGENTS[agent]}`,
  );
}

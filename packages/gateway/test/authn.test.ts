import { generateKeyPair, SignJWT, UnsecuredJWT } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AuthError, bearerToken, createVerifier, identityFromClaims } from '../src/authn.ts';
import { type FakeIdp, startFakeIdp } from './fake-idp.ts';

describe('identityFromClaims', () => {
  it('agent alone (client credentials: Keycloak sets client_id)', () => {
    expect(
      identityFromClaims({
        sub: 'sa-uuid',
        azp: 'agent-ops',
        client_id: 'agent-ops',
        scope: 'profile email',
        jti: 't1',
      }),
    ).toMatchObject({
      agentId: 'agent-ops',
      userId: null,
      userName: null,
      scopes: ['profile', 'email'],
      tokenId: 't1',
    });
  });

  it('agent for a user (token exchange: sub = user, azp = agent)', () => {
    expect(
      identityFromClaims({ sub: 'alice-uuid', azp: 'agent-support', preferred_username: 'alice' }),
    ).toMatchObject({ agentId: 'agent-support', userId: 'alice-uuid', userName: 'alice' });
  });

  it('agent for a user via RFC 8693 act claim (takes precedence over azp)', () => {
    expect(
      identityFromClaims({
        sub: 'alice-uuid',
        azp: 'something-else',
        act: { sub: 'sa-uuid', client_id: 'agent-support' },
      }),
    ).toMatchObject({ agentId: 'agent-support', userId: 'alice-uuid' });
    // Cognito style: act.sub is the client id.
    expect(identityFromClaims({ sub: 'alice-uuid', act: { sub: 'agent-support' } }).agentId).toBe(
      'agent-support',
    );
  });

  it.each([
    ['no sub', { azp: 'agent-ops' }],
    ['no azp, no client_id, no act', { sub: 'alice-uuid' }],
    ['act is not an object', { sub: 'alice-uuid', act: 'agent-support' }],
    ['act without sub or client_id', { sub: 'alice-uuid', act: {} }],
    ['act is null', { sub: 'alice-uuid', act: null }],
    ['empty azp', { sub: 'alice-uuid', azp: '' }],
  ])('rejects %s', (_label, claims) => {
    expect(() => identityFromClaims(claims)).toThrow(AuthError);
  });
});

describe('createVerifier', () => {
  let idp: FakeIdp;
  let verify: ReturnType<typeof createVerifier>;
  const agent = { sub: 'sa-uuid', azp: 'agent-ops', client_id: 'agent-ops' };
  beforeAll(async () => {
    idp = await startFakeIdp();
    verify = createVerifier({ issuer: idp.issuer, audience: 'procura-gateway', jwks: idp.jwks });
  });
  afterAll(() => {
    idp.close();
  });

  it('accepts a valid token', async () => {
    expect((await verify(await idp.sign(agent))).agentId).toBe('agent-ops');
  });

  it('rejects an expired token', async () => {
    await expect(verify(await idp.sign(agent, { expiresIn: '-1m' }))).rejects.toThrow(
      'ERR_JWT_EXPIRED',
    );
  });

  it('rejects a token from another issuer', async () => {
    await expect(verify(await idp.sign(agent, { issuer: 'https://evil.example' }))).rejects.toThrow(
      AuthError,
    );
  });

  it('rejects a token for another audience (no confused deputy via foreign tokens)', async () => {
    await expect(verify(await idp.sign(agent, { audience: 'notes' }))).rejects.toThrow(
      'ERR_JWT_CLAIM_VALIDATION_FAILED',
    );
  });

  it('rejects a token signed with an unknown key', async () => {
    const { privateKey } = await generateKeyPair('RS256');
    await expect(verify(await idp.sign(agent, { key: privateKey }))).rejects.toThrow(AuthError);
  });

  it('rejects an unsigned (alg=none) token', async () => {
    const unsigned = new UnsecuredJWT(agent)
      .setIssuer(idp.issuer)
      .setAudience('procura-gateway')
      .setExpirationTime('5m');
    await expect(verify(unsigned.encode())).rejects.toThrow(AuthError);
  });

  it('rejects an HMAC token (algorithm confusion)', async () => {
    const hs = await new SignJWT(agent)
      .setProtectedHeader({ alg: 'HS256', kid: 'k1' })
      .setIssuer(idp.issuer)
      .setAudience('procura-gateway')
      .setExpirationTime('5m')
      .sign(new TextEncoder().encode('x'.repeat(32)));
    await expect(verify(hs)).rejects.toThrow(AuthError);
  });

  it('rejects a token without exp', async () => {
    const noExp = await new SignJWT(agent)
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(idp.issuer)
      .setAudience('procura-gateway')
      .sign(idp.privateKey);
    await expect(verify(noExp)).rejects.toThrow('ERR_JWT_CLAIM_VALIDATION_FAILED');
  });

  it('rejects garbage', async () => {
    await expect(verify('not-a-jwt')).rejects.toThrow(AuthError);
  });
});

describe('bearerToken', () => {
  it('extracts a bearer token, case-insensitive scheme', () => {
    expect(bearerToken('Bearer abc.def.ghi')).toBe('abc.def.ghi');
    expect(bearerToken('bearer abc')).toBe('abc');
  });
  it.each([undefined, '', 'Basic dXNlcjpwYXNz', 'Bearer', 'Bearer a b', 'Token abc'])(
    'rejects %j',
    (header) => {
      expect(bearerToken(header)).toBeUndefined();
    },
  );
});

describe('cognito claim profile', () => {
  const scope = 'procura-gateway/tools';
  it('machine token (sub === client_id): the agent acting alone', () => {
    expect(
      identityFromClaims(
        { sub: 'agentclient1', client_id: 'agentclient1', token_use: 'access', scope },
        'cognito',
      ),
    ).toMatchObject({
      agentId: 'agentclient1',
      userId: null,
    });
  });
  it('user token issued to an app client: agent = client_id, user = sub, name = username', () => {
    expect(
      identityFromClaims(
        {
          sub: 'alice-uuid',
          client_id: 'appclient',
          username: 'alice',
          token_use: 'access',
          scope,
        },
        'cognito',
      ),
    ).toMatchObject({
      agentId: 'appclient',
      userId: 'alice-uuid',
      userName: 'alice',
    });
  });
  it('delegated token (act from token exchange) names the actor', () => {
    expect(
      identityFromClaims(
        { sub: 'alice-uuid', username: 'alice', act: { sub: 'agentclient1' } },
        'cognito',
      ),
    ).toMatchObject({
      agentId: 'agentclient1',
      userId: 'alice-uuid',
      userName: 'alice',
    });
  });
  it('the keycloak profile would misread a cognito user token: why the profile exists', () => {
    expect(
      identityFromClaims({ sub: 'alice-uuid', client_id: 'appclient', username: 'alice' }).userId,
    ).toBeNull();
  });
  it('rejects a cognito token without client_id or act', () => {
    expect(() => identityFromClaims({ sub: 'alice-uuid' }, 'cognito')).toThrow(AuthError);
  });

  describe('verifier', () => {
    let idp: FakeIdp;
    let verify: ReturnType<typeof createVerifier>;
    beforeAll(async () => {
      idp = await startFakeIdp();
      verify = createVerifier({
        issuer: idp.issuer,
        audience: 'procura-gateway',
        jwks: idp.jwks,
        profile: 'cognito',
      });
    });
    afterAll(() => {
      idp.close();
    });
    const sign = (claims: Record<string, unknown>) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
        .setIssuer(idp.issuer)
        .setExpirationTime('5m')
        .sign(idp.privateKey);

    it('accepts an access token scoped to the resource server (no aud, as Cognito issues them)', async () => {
      const t = await sign({
        sub: 'c1',
        client_id: 'c1',
        token_use: 'access',
        scope: 'procura-gateway/tools',
      });
      expect((await verify(t)).agentId).toBe('c1');
    });
    it('accepts an exchanged token whose aud is the gateway', async () => {
      const t = await sign({
        sub: 'alice-uuid',
        aud: 'procura-gateway',
        token_use: 'access',
        act: { sub: 'c1' },
      });
      expect((await verify(t)).userId).toBe('alice-uuid');
    });
    it.each([
      [
        'an ID token',
        { sub: 'c1', client_id: 'c1', token_use: 'id', scope: 'procura-gateway/tools' },
      ],
      [
        'a token for another resource server',
        { sub: 'c1', client_id: 'c1', token_use: 'access', scope: 'billing/read' },
      ],
      [
        'a scope that only starts like ours',
        { sub: 'c1', client_id: 'c1', token_use: 'access', scope: 'procura-gateway-evil/tools' },
      ],
      [
        'another aud and no scope',
        { sub: 'c1', client_id: 'c1', token_use: 'access', aud: 'other' },
      ],
    ])('rejects %s', async (_label, claims) => {
      await expect(verify(await sign(claims))).rejects.toThrow(AuthError);
    });
  });
});

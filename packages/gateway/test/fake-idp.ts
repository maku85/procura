import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { text } from 'node:stream/consumers';
import {
  type CryptoKey,
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  type JWTPayload,
  SignJWT,
} from 'jose';

/** A minimal OIDC issuer for tests: JWKS endpoint, client-credentials token endpoint, and a token signer. */
export interface FakeIdp {
  issuer: string;
  jwksUrl: string;
  tokenUrl: string;
  jwks: ReturnType<typeof createLocalJWKSet>;
  sign(
    claims: JWTPayload,
    opts?: { expiresIn?: string; key?: CryptoKey; issuer?: string; audience?: string },
  ): Promise<string>;
  privateKey: CryptoKey;
  /** Scope of each client-credentials request ('' = none). */
  tokenRequests: string[];
  close(): void;
}

export async function startFakeIdp(): Promise<FakeIdp> {
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
  const jwks = createLocalJWKSet({ keys: [jwk] });
  const idp: FakeIdp = {
    issuer: '',
    jwksUrl: '',
    tokenUrl: '',
    jwks,
    privateKey,
    tokenRequests: [],
    sign: (claims, opts = {}) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
        .setIssuer(opts.issuer ?? idp.issuer)
        .setAudience(opts.audience ?? 'procura-gateway')
        .setIssuedAt()
        .setExpirationTime(opts.expiresIn ?? '5m')
        .sign(opts.key ?? privateKey),
    close: () => server.close(),
  };
  const server: Server = createServer(async (req, res) => {
    if (req.url === '/jwks') {
      res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ keys: [jwk] }));
      return;
    }
    if (req.url === '/token' && req.method === 'POST') {
      const scope = new URLSearchParams(await text(req)).get('scope') ?? '';
      idp.tokenRequests.push(scope);
      const ok =
        req.headers.authorization ===
        `Basic ${Buffer.from('procura-gateway:s3cret').toString('base64')}`;
      if (!ok) {
        res.writeHead(401).end();
        return;
      }
      // Mirrors the demo realm: `upstream-<name>` yields that audience only, no scope yields no upstream audience.
      void new SignJWT({ azp: 'procura-gateway', client_id: 'procura-gateway', sub: 'sa-gateway' })
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
        .setIssuer(idp.issuer)
        .setAudience(scope.replace('upstream-', '') || 'account')
        .setExpirationTime('5m')
        .sign(privateKey)
        .then((token) => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ access_token: token, expires_in: 300, token_type: 'Bearer' }));
        });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  Object.assign(idp, {
    issuer: `${base}/realms/test`,
    jwksUrl: `${base}/jwks`,
    tokenUrl: `${base}/token`,
  });
  return idp;
}

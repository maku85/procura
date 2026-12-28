import { errors, type JWTPayload, type JWTVerifyGetKey, jwtVerify } from 'jose';

/** Who is calling (agent) and for whom (user). `userId === null` means the agent acts on its own behalf. */
export interface Identity {
  agentId: string;
  /** Stable subject (`sub`) of the human the agent acts for. */
  userId: string | null;
  /** Human-readable name (`preferred_username`); policies match on it or on `sub:<userId>`. Mutable, so audit keeps both. */
  userName: string | null;
  scopes: string[];
  tokenId: string | null;
  expiresAt: number;
}

/** A token we refuse. The message is safe to log: it never contains token material. */
export class AuthError extends Error {}

const str = (v: unknown) => (typeof v === 'string' && v !== '' ? v : undefined);

/**
 * Claim mapping, in order:
 * 1. RFC 8693 `act` claim (Keycloak delegation preview, Cognito delegation): agent = actor, user = `sub`.
 * 2. Keycloak puts `client_id` only on service-account (client credentials) tokens: agent alone.
 * 3. Otherwise a user token obtained or exchanged by the client in `azp`: agent = `azp`, user = `sub`.
 */
/**
 * Which IdP's claim conventions to apply. They differ exactly where it matters for attribution:
 * - keycloak: `client_id` appears only on service-account tokens; a user token names its client in `azp`.
 * - cognito: every access token has `client_id`; machine tokens have `sub === client_id`; the username is
 *   `username`; there is no `aud` (resource servers show up as `<identifier>/<scope>` scopes).
 * Both: an RFC 8693 `act` claim names the actor, and wins.
 */
export type ClaimProfile = 'keycloak' | 'cognito';

export function identityFromClaims(c: JWTPayload, profile: ClaimProfile = 'keycloak'): Identity {
  const base = {
    scopes: str(c.scope)?.split(' ').filter(Boolean) ?? [],
    tokenId: str(c.jti) ?? null,
    expiresAt: c.exp ?? 0,
  };
  const sub = str(c.sub);
  if (!sub) throw new AuthError('token has no subject');

  if (c.act !== undefined) {
    const act = c.act as Record<string, unknown> | null;
    const agentId =
      typeof act === 'object' && act ? (str(act.client_id) ?? str(act.sub)) : undefined;
    if (!agentId) throw new AuthError('malformed act claim');
    return {
      ...base,
      agentId,
      userId: sub,
      userName: str(c.preferred_username) ?? str(c.username) ?? null,
    };
  }

  if (profile === 'cognito') {
    const clientId = str(c.client_id);
    if (!clientId) throw new AuthError('token does not identify a client (no client_id)');
    if (sub === clientId) return { ...base, agentId: clientId, userId: null, userName: null };
    return { ...base, agentId: clientId, userId: sub, userName: str(c.username) ?? null };
  }

  const clientId = str(c.client_id);
  if (clientId) return { ...base, agentId: clientId, userId: null, userName: null };

  const azp = str(c.azp);
  if (!azp) throw new AuthError('token does not identify a client (no azp)');
  return { ...base, agentId: azp, userId: sub, userName: str(c.preferred_username) ?? null };
}

export interface VerifierOptions {
  issuer: string;
  audience: string;
  jwks: JWTVerifyGetKey;
  profile?: ClaimProfile;
}

/**
 * Cognito access tokens carry no `aud` (exchanged tokens do): accept either `aud` = audience or a scope of the
 * resource server `<audience>/...`. ID tokens (`token_use: id`) are never accepted as access tokens.
 */
function checkCognitoAudience(c: JWTPayload, audience: string): void {
  if (c.token_use !== 'access') throw new AuthError('not an access token');
  const aud = typeof c.aud === 'string' ? [c.aud] : (c.aud ?? []);
  const scopes = str(c.scope)?.split(' ') ?? [];
  if (!aud.includes(audience) && !scopes.some((s) => s.startsWith(`${audience}/`)))
    throw new AuthError('token is not for this resource server');
}

/** Asymmetric algorithms only: `none` and HMAC (key-confusion attacks) are never accepted. */
const ALGORITHMS = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'EdDSA',
];

export function createVerifier({ issuer, audience, jwks, profile = 'keycloak' }: VerifierOptions) {
  return async (token: string): Promise<Identity> => {
    try {
      const { payload } = await jwtVerify(token, jwks, {
        issuer,
        ...(profile === 'keycloak' && { audience }),
        algorithms: ALGORITHMS,
        requiredClaims: ['exp', 'sub'],
      });
      if (profile === 'cognito') checkCognitoAudience(payload, audience);
      return identityFromClaims(payload, profile);
    } catch (err) {
      if (err instanceof errors.JOSEError) throw new AuthError(err.code);
      throw err; // e.g. JWKS endpoint unreachable: a server problem, not a bad token
    }
  };
}

/** `Authorization: Bearer <token>` → token. Anything else (other schemes, query-string tokens) → undefined. */
export function bearerToken(header: string | undefined): string | undefined {
  return /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i.exec(header ?? '')?.[1];
}

import type { AuthProvider } from '@modelcontextprotocol/client';

export interface ClientCredentials {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  /** Requested scope: makes the IdP issue a token for one upstream only. */
  scope?: string | undefined;
}

/**
 * The gateway's OWN credentials for upstreams (OAuth client credentials), cached until shortly before expiry.
 * Agent tokens are never forwarded upstream.
 */
export function clientCredentialsProvider({
  tokenUrl,
  clientId,
  clientSecret,
  scope,
}: ClientCredentials): AuthProvider {
  let cached: { token: string; refreshAt: number } | undefined;
  let pending: Promise<string> | undefined; // concurrent callers share one in-flight request

  async function fetchToken(): Promise<string> {
    const res = await fetch(tokenUrl, {
      method: 'POST',
      headers: {
        authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`,
      },
      body: new URLSearchParams({ grant_type: 'client_credentials', ...(scope && { scope }) }),
    });
    if (!res.ok) throw new Error(`token endpoint returned ${res.status}`);
    const body = (await res.json()) as { access_token: string; expires_in: number };
    cached = { token: body.access_token, refreshAt: Date.now() + (body.expires_in - 30) * 1000 };
    return cached.token;
  }

  return {
    async token() {
      if (cached && Date.now() < cached.refreshAt) return cached.token;
      pending ??= fetchToken().finally(() => {
        pending = undefined;
      });
      return pending;
    },
    onUnauthorized() {
      cached = undefined; // e.g. key rotation or revocation: fetch a fresh token and let the transport retry once
      return Promise.resolve();
    },
  };
}

# ADR 0002: Keycloak locally, any OIDC issuer in production; attribution from token claims

**Status:** accepted (M2, Cognito profile in M9)

## Context

"Agent X acted for user Y" must come from the identity provider, not from something the agent claims. That
needs OAuth 2.0 Token Exchange (RFC 8693): the agent trades the user's token for a token naming both.

## Decision

- **Locally: Keycloak 26.8**, standard token exchange (generally available). The exchanged token carries
  `sub` = user and `azp` = agent; Keycloak sets `client_id` only on service-account tokens.
  Keycloak's `act`-claim delegation is still a preview feature (and silently drops the claim when its
  prerequisites are missing), so it is supported but not relied on.
- **Identity mapping, in order:** an RFC 8693 `act` claim names the agent; otherwise per-IdP rules selected by
  `auth.profile` (`keycloak` or `cognito`).
- **On AWS: Cognito** (token exchange since 2026-11-12, `act` claim with an actor token). Its claims differ
  (`client_id` on user tokens, no `aud`), hence the `cognito` profile.

## Consequences

- Any OIDC issuer works if its claims fit a profile; a new IdP may need a new profile (a few lines + tests).
- The demo obtains the user's own token with a password grant on a demo-only client; real deployments need an
  interactive login (authorization code + PKCE) in front.
- Cognito's behavior is verified against its documentation and Cognito-shaped tokens, not a live user pool.

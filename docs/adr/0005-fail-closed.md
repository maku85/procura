# ADR 0005: fail closed, everywhere

**Status:** accepted (applied from M2 to M8)

## Context

A security gateway that opens when a dependency fails is a gateway that an attacker can open by making a
dependency fail.

## Decision

Every component whose answer gates a call denies when it cannot answer:

| Failure                              | Behavior                                                       |
| ------------------------------------ | -------------------------------------------------------------- |
| Invalid token, unknown key, JWKS bad | 401                                                            |
| Policy file invalid                  | gateway refuses to start; on reload the last good policy stays |
| Policy engine error (OPA)            | call denied, `decision = error`; tool hidden from `tools/list` |
| Quota store (Redis) down             | quota-covered calls denied; other tools unaffected             |
| Audit write fails                    | the client gets an error                                       |
| Secret in the input                  | call denied before policy evaluation                           |
| Oversized string vs policy regex     | deny conditions count as met, allow conditions as not met      |

## Consequences

- Availability depends on Postgres, Redis (for quota-covered tools), the IdP's JWKS and, with OPA, OPA. This is
  the intended trade-off; it is listed in the README's limitations.
- Telemetry is the exception: losing the OTel Collector never affects calls.

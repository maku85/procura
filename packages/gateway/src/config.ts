import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parse } from 'yaml';
import * as z from 'zod/v4';
import { QuotaSchema } from './quota.ts';
import { RedactionSchema } from './redaction.ts';

// Lowercase words joined by single dashes: no underscores, so an upstream name can never contain the `__` separator.
const UpstreamName = z
  .string()
  .regex(/^[a-z0-9]+(-[a-z0-9]+)*$/, 'lowercase letters, digits and single dashes');

export const ConfigSchema = z.object({
  host: z.string().default('127.0.0.1'),
  port: z.number().int().min(0).max(65535).default(3000),
  /** Public base URL of the gateway; the protected resource is `${publicUrl}/mcp`. */
  publicUrl: z.url(),
  /** Accepted Host/Origin hostnames (DNS rebinding protection). */
  allowedHosts: z.array(z.string()).default(['localhost', '127.0.0.1']),
  /** Inbound: how agent tokens are validated. */
  auth: z.object({
    /** Claim conventions of the IdP (see ClaimProfile in authn.ts). */
    profile: z.enum(['keycloak', 'cognito']).default('keycloak'),
    issuer: z.url(),
    audience: z.string().min(1),
    /** Fetched and cached by jose; may differ from the issuer host (e.g. inside Docker). */
    jwksUrl: z.url(),
  }),
  /** Outbound: the gateway's own client credentials for upstreams. Secret comes from the environment. */
  upstreamAuth: z
    .object({
      tokenUrl: z.url(),
      clientId: z.string().min(1),
      clientSecret: z.string().min(1, 'set PROCURA_UPSTREAM_CLIENT_SECRET'),
    })
    .optional(),
  /** Secret/PII detectors and their per-direction actions; defaults apply when omitted. */
  redaction: RedactionSchema,
  /** Usage quotas per (agent, user, tool), counted in Redis. */
  quotas: QuotaSchema,
  /** Policy engine: the built-in YAML engine (file hot-reloaded by the gateway) or an OPA server. */
  policy: z.discriminatedUnion('engine', [
    // `file`: relative paths resolve against the config file's directory.
    z.strictObject({ engine: z.literal('yaml'), file: z.string().min(1) }),
    z.strictObject({
      engine: z.literal('opa'),
      url: z.url(),
      decisionPath: z
        .string()
        .regex(/^[a-z0-9_]+(\/[a-z0-9_]+)*$/)
        .default('procura/decision'),
      timeoutMs: z.number().int().positive().default(1000),
    }),
  ]),
  upstreams: z
    .array(
      z.strictObject({
        name: UpstreamName,
        url: z.url(),
        /** OAuth scope requested with `upstreamAuth`, for a token only this upstream accepts. Omitted: the IdP's default. */
        scope: z.string().min(1).optional(),
      }),
    )
    .min(1)
    .refine(
      (u) => new Set(u.map((x) => x.name)).size === u.length,
      'upstream names must be unique',
    ),
});

export type Config = z.infer<typeof ConfigSchema>;
export type UpstreamConfig = Config['upstreams'][number];

/** `${NAME}` placeholders are replaced from the environment, so one config file serves every deployment. */
export function expandEnv(text: string, env: NodeJS.ProcessEnv): string {
  return text.replace(/\$\{([A-Z][A-Z0-9_]*)\}/g, (_, name: string) => {
    const value = env[name];
    if (value === undefined) throw new Error(`config references \${${name}}, which is not set`);
    return value;
  });
}

export function loadConfig(path: string, env = process.env): Config {
  const raw = parse(expandEnv(readFileSync(path, 'utf8'), env)) as {
    upstreamAuth?: Record<string, unknown>;
    policy?: Record<string, unknown>;
  };
  // Switch engines without editing the file (e.g. `make up-opa`): PROCURA_OPA_URL selects OPA.
  if (env.PROCURA_OPA_URL) raw.policy = { engine: 'opa', url: env.PROCURA_OPA_URL };
  if (raw.policy?.engine === 'yaml' && typeof raw.policy.file === 'string')
    raw.policy.file = resolve(dirname(path), raw.policy.file);
  // Secrets never live in the config file.
  if (raw.upstreamAuth) raw.upstreamAuth.clientSecret = env.PROCURA_UPSTREAM_CLIENT_SECRET ?? '';
  return ConfigSchema.parse(raw);
}

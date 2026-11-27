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
  /** YAML policy file; relative paths resolve against the config file's directory. Hot-reloaded. */
  policyFile: z.string().min(1),
  upstreams: z
    .array(z.object({ name: UpstreamName, url: z.url() }))
    .min(1)
    .refine((u) => new Set(u.map((x) => x.name)).size === u.length, 'upstream names must be unique'),
});

export type Config = z.infer<typeof ConfigSchema>;
export type UpstreamConfig = Config['upstreams'][number];

export function loadConfig(path: string, env = process.env): Config {
  const raw = parse(readFileSync(path, 'utf8')) as {
    upstreamAuth?: Record<string, unknown>;
    policyFile?: unknown;
  };
  if (typeof raw.policyFile === 'string') raw.policyFile = resolve(dirname(path), raw.policyFile);
  // Secrets never live in the config file.
  if (raw.upstreamAuth) raw.upstreamAuth.clientSecret = env.PROCURA_UPSTREAM_CLIENT_SECRET ?? '';
  return ConfigSchema.parse(raw);
}

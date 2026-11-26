import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import * as z from 'zod/v4';

// Lowercase words joined by single dashes: no underscores, so an upstream name can never contain the `__` separator.
const UpstreamName = z
  .string()
  .regex(/^[a-z0-9]+(-[a-z0-9]+)*$/, 'lowercase letters, digits and single dashes');

export const ConfigSchema = z.object({
  host: z.string().default('127.0.0.1'),
  port: z.number().int().min(0).max(65535).default(3000),
  /** Accepted Host/Origin hostnames (DNS rebinding protection). */
  allowedHosts: z.array(z.string()).default(['localhost', '127.0.0.1']),
  upstreams: z
    .array(z.object({ name: UpstreamName, url: z.url() }))
    .min(1)
    .refine((u) => new Set(u.map((x) => x.name)).size === u.length, 'upstream names must be unique'),
});

export type Config = z.infer<typeof ConfigSchema>;
export type UpstreamConfig = Config['upstreams'][number];

export function loadConfig(path: string): Config {
  return ConfigSchema.parse(parse(readFileSync(path, 'utf8')));
}

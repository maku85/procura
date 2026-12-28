import {
  type AuthProvider,
  Client,
  StreamableHTTPClientTransport,
} from '@modelcontextprotocol/client';
import { ProtocolError, ProtocolErrorCode, type Tool } from '@modelcontextprotocol/server';
import type { FastifyBaseLogger } from 'fastify';
import type { UpstreamConfig } from './config.ts';
import { type ClientCredentials, clientCredentialsProvider } from './upstream-auth.ts';

export const SEPARATOR = '__';

/** `notes__read_note` → `{ upstream: 'notes', tool: 'read_note' }`. Splits on the first separator only. */
export function splitToolName(name: string): { upstream: string; tool: string } | undefined {
  const i = name.indexOf(SEPARATOR);
  if (i <= 0 || i + SEPARATOR.length === name.length) return undefined;
  return { upstream: name.slice(0, i), tool: name.slice(i + SEPARATOR.length) };
}

/** MCP client side of the gateway: one client per configured upstream, connected lazily. */
export class Upstreams {
  readonly #configs: UpstreamConfig[];
  readonly #log: FastifyBaseLogger;
  /** One provider, so one token, per upstream: a token leaked by one is useless at the others (given its `scope`). */
  readonly #auth = new Map<string, AuthProvider>();
  readonly #clients = new Map<string, Promise<Client>>();
  /** Namespaced names seen in upstream listings. */
  readonly #listed = new Set<string>();

  constructor(configs: UpstreamConfig[], log: FastifyBaseLogger, credentials?: ClientCredentials) {
    this.#configs = configs;
    this.#log = log;
    if (credentials)
      for (const { name, scope } of configs)
        this.#auth.set(name, clientCredentialsProvider({ ...credentials, scope }));
  }

  #client(upstream: UpstreamConfig): Promise<Client> {
    let client = this.#clients.get(upstream.name);
    if (!client) {
      const c = new Client({ name: 'procura', version: '0.1.0' });
      const authProvider = this.#auth.get(upstream.name);
      const transport = new StreamableHTTPClientTransport(
        new URL(upstream.url),
        authProvider ? { authProvider } : {},
      );
      client = c.connect(transport).then(() => c);
      // A failed connect is not cached: the next request retries.
      client.catch(() => this.#clients.delete(upstream.name));
      this.#clients.set(upstream.name, client);
    }
    return client;
  }

  /** All upstream tools, namespaced, in config order. An unreachable upstream is skipped, not fatal. */
  async listTools(): Promise<Tool[]> {
    const results = await Promise.allSettled(
      this.#configs.map(async (upstream) => {
        const client = await this.#client(upstream);
        const tools: Tool[] = [];
        let cursor: string | undefined;
        do {
          const page = await client.listTools(cursor ? { cursor } : {});
          tools.push(...page.tools);
          cursor = page.nextCursor;
        } while (cursor);
        return tools.map((t) => {
          const name = `${upstream.name}${SEPARATOR}${t.name}`;
          this.#listed.add(name);
          return { ...t, name };
        });
      }),
    );
    return results.flatMap((r, i) => {
      if (r.status === 'fulfilled') return r.value;
      this.#log.warn(
        { upstream: this.#configs[i]?.name, err: errorMessage(r.reason) },
        'upstream tools/list failed',
      );
      return [];
    });
  }

  /** Bounded metric labels: the caller picks the name, so only configured upstreams and listed tools appear as is. */
  metricLabels(name: string): { upstream: string; tool: string } {
    const upstream = splitToolName(name)?.upstream;
    return {
      upstream: this.#configs.find((u) => u.name === upstream)?.name ?? 'unknown',
      tool: this.#listed.has(name) ? name : 'unknown',
    };
  }

  /** `meta` goes to the upstream as request `_meta` (e.g. W3C trace context per the 2026-07-28 spec). */
  async callTool(
    name: string,
    args: Record<string, unknown> | undefined,
    meta: Record<string, string> = {},
  ) {
    const parsed = splitToolName(name);
    const upstream = parsed && this.#configs.find((u) => u.name === parsed.upstream);
    if (!parsed || !upstream)
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `Unknown tool: ${name}`);
    try {
      const client = await this.#client(upstream);
      return await client.callTool({ name: parsed.tool, arguments: args ?? {}, _meta: meta });
    } catch (err) {
      if (err instanceof ProtocolError) throw err; // the upstream answered: pass its error through unchanged
      // Never log arguments here: they are unredacted until M5.
      this.#log.error(
        { upstream: upstream.name, tool: parsed.tool, err: errorMessage(err) },
        'upstream call failed',
      );
      throw new ProtocolError(
        ProtocolErrorCode.InternalError,
        `Upstream ${upstream.name} unavailable`,
      );
    }
  }
}

const errorMessage = (err: unknown) => (err instanceof Error ? err.message : String(err));

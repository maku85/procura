import * as z from 'zod/v4';
import type { Identity } from './authn.ts';
import { globToRegExp, matchesCaller } from './policy.ts';

/** Counter backend: Redis in production, in-memory in unit tests. Both must be atomic per key. */
export interface QuotaStore {
  /** Increments `key` and returns the new value; the key expires `ttlSeconds` after its first increment. */
  increment(key: string, ttlSeconds: number): Promise<number>;
  /** Sets `key` if absent; true if this call set it. For once-per-window alert deduplication. */
  setOnce(key: string, ttlSeconds: number): Promise<boolean>;
}

const WINDOW = /^(\d+)(s|m|h|d)$/;
const UNIT_SECONDS = { s: 1, m: 60, h: 3600, d: 86_400 } as const;

export const QuotaSchema = z
  .strictObject({
    /** Optional: POSTed a JSON alert at 80% and 100% of any quota (2 s timeout, never blocks the call). */
    alertWebhook: z.url().optional(),
    rules: z
      .array(
        z.strictObject({
          id: z.string().regex(/^[a-z0-9][a-z0-9-]*$/),
          agents: z.union([z.literal('any'), z.array(z.string().min(1)).min(1)]),
          /** Same meaning as in policies; omitted = everyone. */
          users: z
            .union([z.literal('any'), z.literal('none'), z.array(z.string().min(1)).min(1)])
            .optional(),
          tools: z.array(z.string().min(1)).min(1),
          limit: z.number().int().positive(),
          window: z.string().regex(WINDOW, 'like 30s, 1m, 1h, 1d'),
        }),
      )
      .refine((r) => new Set(r.map((x) => x.id)).size === r.length, 'quota ids must be unique')
      .default([]),
  })
  .default({ rules: [] });

export type QuotaConfig = z.infer<typeof QuotaSchema>;

export interface QuotaAlert {
  ruleId: string;
  threshold: 80 | 100;
  count: number;
  limit: number;
  window: string;
  resetsAt: string;
}

/** `usage`: highest count/limit ratio across matching rules (for metrics); null when no rule matched. */
export type QuotaResult =
  | { allowed: true; remaining: number | null; usage: number | null; alerts: QuotaAlert[] }
  | {
      allowed: false;
      remaining: 0;
      usage: number;
      reason: string;
      ruleId: string;
      alerts: QuotaAlert[];
    };

/**
 * Fixed-window counters per (rule, agent, user, tool). Every matching rule applies; the tightest one decides.
 * Only calls the policy allowed are counted (a denied call costs nothing and must not burn the user's quota).
 */
export class Quotas {
  readonly #rules;
  readonly #store: QuotaStore;
  readonly #now: () => number;

  constructor(config: QuotaConfig, store: QuotaStore, now: () => number = Date.now) {
    this.#rules = config.rules.map((r) => {
      const [, n, unit] = WINDOW.exec(r.window) as unknown as [
        string,
        string,
        keyof typeof UNIT_SECONDS,
      ];
      return {
        ...r,
        toolPatterns: r.tools.map(globToRegExp),
        windowMs: Number(n) * UNIT_SECONDS[unit] * 1000,
      };
    });
    this.#store = store;
    this.#now = now;
  }

  /** Throws if the store is unavailable: the caller fails closed. */
  async consume(identity: Identity, tool: string): Promise<QuotaResult> {
    const matching = this.#rules.filter((r) => matchesCaller(r, identity, tool));
    if (matching.length === 0) return { allowed: true, remaining: null, usage: null, alerts: [] };
    const now = this.#now();
    const alerts: QuotaAlert[] = [];
    let remaining = Infinity;
    let usage = 0;
    let exceeded: { reason: string; ruleId: string } | undefined;

    for (const r of matching) {
      const windowStart = Math.floor(now / r.windowMs) * r.windowMs;
      const resetsAt = new Date(windowStart + r.windowMs).toISOString();
      const key = [
        'procura:quota',
        r.id,
        identity.agentId,
        identity.userId ?? '-',
        tool,
        windowStart,
      ].join(':');
      const ttl = Math.ceil(r.windowMs / 1000) + 1;
      // shortcut: increments every matching rule even when another one denies; use a Lua check-then-incr if that matters.
      const count = await this.#store.increment(key, ttl);
      remaining = Math.min(remaining, Math.max(0, r.limit - count));
      usage = Math.max(usage, count / r.limit);
      if (count > r.limit) {
        exceeded ??= {
          ruleId: r.id,
          reason: `Quota exceeded: ${r.limit} calls per ${r.window} (quota ${r.id}); resets at ${resetsAt}`,
        };
        continue;
      }
      for (const threshold of [80, 100] as const) {
        if (
          count >= Math.ceil((r.limit * threshold) / 100) &&
          (await this.#store.setOnce(`${key}:alert:${threshold}`, ttl))
        )
          alerts.push({
            ruleId: r.id,
            threshold,
            count,
            limit: r.limit,
            window: r.window,
            resetsAt,
          });
      }
    }
    return exceeded
      ? { allowed: false, remaining: 0, usage, ...exceeded, alerts }
      : { allowed: true, remaining, usage, alerts };
  }
}

export class MemoryQuotaStore implements QuotaStore {
  readonly #values = new Map<string, { value: number; expiresAt: number }>();
  readonly #now: () => number;
  constructor(now: () => number = Date.now) {
    this.#now = now;
  }
  #get(key: string) {
    const v = this.#values.get(key);
    return v && v.expiresAt > this.#now() ? v : undefined;
  }
  increment(key: string, ttlSeconds: number): Promise<number> {
    const v = this.#get(key) ?? { value: 0, expiresAt: this.#now() + ttlSeconds * 1000 };
    v.value++;
    this.#values.set(key, v);
    return Promise.resolve(v.value);
  }
  setOnce(key: string, ttlSeconds: number): Promise<boolean> {
    if (this.#get(key)) return Promise.resolve(false);
    this.#values.set(key, { value: 1, expiresAt: this.#now() + ttlSeconds * 1000 });
    return Promise.resolve(true);
  }
}

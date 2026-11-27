import * as z from 'zod/v4';
import type { Decision, PolicyEngine, PolicyInput } from './policy.ts';

/** What `data.procura.decision` must return. Anything else is an error, and errors deny. */
const OpaDecision = z.strictObject({
  effect: z.enum(['allow', 'deny']),
  rule_id: z.string().nullable(),
  reason: z.string(),
  version: z.string().min(1),
});

export interface OpaOptions {
  /** OPA server base URL, e.g. http://opa:8181. */
  url: string;
  /** Data path of the decision document. */
  decisionPath?: string;
  timeoutMs?: number;
}

/**
 * Asks an OPA server (REST Data API) for each decision. The policy, its deny-overrides logic and its version
 * live in Rego; hot reload is OPA's job (`opa run --watch`). Fails closed: unreachable, slow, undefined or
 * malformed answers throw, and the gateway turns that into a denial.
 */
export class OpaPolicyEngine implements PolicyEngine {
  #version = 'opa:unknown';
  readonly #endpoint: string;
  readonly #timeoutMs: number;

  constructor({ url, decisionPath = 'procura/decision', timeoutMs = 1000 }: OpaOptions) {
    this.#endpoint = new URL(`/v1/data/${decisionPath}`, url).href;
    this.#timeoutMs = timeoutMs;
  }

  /** Last version OPA reported: used for events that never reach a decision (e.g. a redaction block). */
  get version(): string {
    return this.#version;
  }

  async evaluate({ identity, tool, args }: PolicyInput): Promise<Decision> {
    const res = await fetch(this.#endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        input: {
          identity: {
            agentId: identity.agentId,
            userId: identity.userId,
            userName: identity.userName,
            scopes: identity.scopes,
          },
          tool,
          args: args ?? null,
          listing: args === undefined,
        },
      }),
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    if (!res.ok) throw new Error(`OPA returned HTTP ${res.status}`);
    const body = (await res.json()) as { result?: unknown };
    // `result` is absent when the decision is undefined (e.g. policy not loaded): never read that as allow.
    if (body.result === undefined) throw new Error(`OPA decision ${this.#endpoint} is undefined`);
    const parsed = OpaDecision.safeParse(body.result);
    if (!parsed.success) throw new Error('OPA decision does not match the expected shape');
    const { effect, rule_id: ruleId, reason, version } = parsed.data;
    this.#version = version;
    return { effect, ruleId, reason, version };
  }
}

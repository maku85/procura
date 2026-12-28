import { createHash } from 'node:crypto';
import { parse } from 'yaml';
import * as z from 'zod/v4';
import type { Identity } from './authn.ts';

export interface PolicyInput {
  identity: Identity;
  /** Namespaced tool name, e.g. `customers__search`. */
  tool: string;
  /**
   * Call arguments. `undefined` means "listing": could this identity call this tool at all? Used to filter
   * `tools/list`: allow rules count regardless of their argument conditions; only unconditional denies hide a tool.
   */
  args?: Record<string, unknown>;
}

export interface Decision {
  effect: 'allow' | 'deny';
  /** The rule that decided, or null for the default. */
  ruleId: string | null;
  reason: string;
  /** Version of the policy that decided (recorded in the audit log). */
  version: string;
}

/**
 * Implemented by the built-in YAML engine and the OPA adapter. `evaluate` may throw (e.g. OPA unreachable):
 * callers must treat that as a denial, never as an allow.
 */
export interface PolicyEngine {
  readonly version: string;
  evaluate(input: PolicyInput): Promise<Decision>;
}

const ArgCondition = z.union([
  z.strictObject({ equals: z.union([z.string(), z.number(), z.boolean()]) }),
  z.strictObject({ in: z.array(z.union([z.string(), z.number(), z.boolean()])).min(1) }),
  z.strictObject({
    matches: z.string().refine((s) => {
      try {
        new RegExp(s, 'u');
        return true;
      } catch {
        return false;
      }
    }, 'invalid regular expression'),
  }),
]);

const SUB = 'sub:';

/**
 * Shared by policy and quota rules. `any`: a delegated user is required. `none`: the agent must act alone. A list: one
 * of these users, each a username or `sub:<id>`, the stable subject that survives (and cannot be gained by) a rename.
 */
export const Users = z.union([
  z.literal('any'),
  z.literal('none'),
  z.array(z.string().regex(/^(?!sub:\s*$)./, 'a username or sub:<id>')).min(1),
]);

const Rule = z.strictObject({
  id: z.string().regex(/^[a-z0-9][a-z0-9-]*$/),
  agents: z.union([z.literal('any'), z.array(z.string().min(1)).min(1)]),
  users: Users,
  /** Globs over namespaced tool names; `*` matches any run of characters. */
  tools: z.array(z.string().min(1)).min(1),
  /** All conditions must hold. Top-level argument names only. */
  args: z.record(z.string(), ArgCondition).optional(),
  effect: z.enum(['allow', 'deny']),
  reason: z.string().optional(),
});

export const PolicySchema = z.strictObject({
  version: z.literal(1),
  default: z.literal('deny'),
  rules: z
    .array(Rule)
    .refine((r) => new Set(r.map((x) => x.id)).size === r.length, 'rule ids must be unique'),
});

type Rule = z.infer<typeof Rule>;
type ArgCondition = z.infer<typeof ArgCondition>;

export const globToRegExp = (glob: string) =>
  new RegExp(
    `^${glob
      .split('*')
      .map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
      .join('.*')}$`,
  );

/** Longest string a policy regex runs on: bounds the cost of a badly written pattern (ReDoS) on agent input. */
export const MAX_MATCH_LENGTH = 8192;

function argHolds(value: unknown, cond: ArgCondition, effect: 'allow' | 'deny'): boolean {
  if ('equals' in cond) return value === cond.equals;
  if ('in' in cond) return cond.in.some((v) => v === value);
  if (typeof value !== 'string') return false;
  // Too long to check safely: fail closed (a deny condition counts as met, an allow condition as not met).
  if (value.length > MAX_MATCH_LENGTH) return effect === 'deny';
  return new RegExp(cond.matches, 'u').test(value);
}

/** A `sub:` entry is compared with the subject only, so a user who takes the name `sub:<id>` gains nothing. */
const isUser = (entry: string, { userId, userName }: Identity) =>
  entry.startsWith(SUB)
    ? userId !== null && entry.slice(SUB.length) === userId
    : entry === userName;

/** Shared by policy and quota rules: does this rule apply to this agent, user and tool? */
export function matchesCaller(
  r: { agents: 'any' | string[]; users?: 'any' | 'none' | string[]; toolPatterns: RegExp[] },
  identity: Identity,
  tool: string,
): boolean {
  if (r.agents !== 'any' && !r.agents.includes(identity.agentId)) return false;
  if (r.users === 'any' && identity.userId === null) return false;
  if (r.users === 'none' && identity.userId !== null) return false;
  if (Array.isArray(r.users) && !r.users.some((u) => isUser(u, identity))) return false;
  return r.toolPatterns.some((p) => p.test(tool));
}

interface CompiledRule extends Rule {
  toolPatterns: RegExp[];
}

/** Deny-overrides: any matching deny wins, then any matching allow, else default deny. Rule order is irrelevant. */
export class YamlPolicyEngine implements PolicyEngine {
  readonly version: string;
  readonly #rules: CompiledRule[];

  constructor(source: string) {
    const policy = PolicySchema.parse(parse(source));
    this.#rules = policy.rules.map((r) => ({ ...r, toolPatterns: r.tools.map(globToRegExp) }));
    this.version = createHash('sha256').update(source).digest('hex').slice(0, 12);
  }

  evaluate({ identity, tool, args }: PolicyInput): Promise<Decision> {
    const listing = args === undefined;
    const matching = this.#rules.filter((r) => {
      if (!matchesCaller(r, identity, tool)) return false;
      if (!r.args) return true;
      // Listing: a conditional allow might apply, a conditional deny might not.
      if (listing) return r.effect === 'allow';
      return Object.entries(r.args).every(([name, cond]) => argHolds(args[name], cond, r.effect));
    });
    const decide = (r: Rule): Decision => ({
      effect: r.effect,
      ruleId: r.id,
      version: this.version,
      reason: r.reason ?? `${r.effect === 'allow' ? 'allowed' : 'denied'} by rule ${r.id}`,
    });
    const deny = matching.find((r) => r.effect === 'deny');
    if (deny) return Promise.resolve(decide(deny));
    const allow = matching.find((r) => r.effect === 'allow');
    if (allow) return Promise.resolve(decide(allow));
    return Promise.resolve({
      effect: 'deny',
      ruleId: null,
      reason: 'no rule allows this call (default deny)',
      version: this.version,
    });
  }
}

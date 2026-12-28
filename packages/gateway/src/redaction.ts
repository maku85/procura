import * as z from 'zod/v4';

/** A detector finds one kind of secret or PII in strings. Patterns are linear-time (no nested unbounded repeats). */
interface Detector {
  name: string;
  pattern: RegExp; // global
  /** Extra check on a match, to cut false positives (e.g. IBAN checksum). */
  validate?: (match: string) => boolean;
}

/** ISO 13616 mod-97 check: only real IBANs are flagged, not any 2-letters-2-digits run. */
function ibanValid(match: string): boolean {
  const iban = match.replace(/ /g, '');
  if (iban.length < 15 || iban.length > 34) return false;
  const digits = (iban.slice(4) + iban.slice(0, 4)).replace(/[A-Z]/g, (c) =>
    String(c.charCodeAt(0) - 55),
  );
  let rem = 0;
  for (const d of digits) rem = (rem * 10 + Number(d)) % 97;
  return rem === 1;
}

// Order matters: specific secrets first, so `Bearer <jwt>` or a key inside an email-like string is named precisely.
export const BUILTIN_DETECTORS = [
  {
    name: 'private_key',
    // A BEGIN line without END (truncated key) still redacts everything after it: fail closed.
    pattern:
      /-----BEGIN[A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----|[\s\S]*)/g,
  },
  { name: 'aws_access_key', pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g },
  { name: 'bearer_token', pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*/g },
  {
    name: 'api_key', // well-known prefixes only: "any high-entropy string" would flag every UUID and hash
    pattern:
      /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,})/g,
  },
  {
    name: 'iban',
    pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g,
    validate: ibanValid,
  },
  {
    name: 'email',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
  },
  {
    name: 'phone', // international format only (+CC ...), 8-15 digits (E.164): local formats are too ambiguous
    pattern: /\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}/g,
    validate: (m) => {
      const n = m.replace(/\D/g, '').length;
      return n >= 8 && n <= 15;
    },
  },
] as const satisfies readonly Detector[];

export type BuiltinName = (typeof BUILTIN_DETECTORS)[number]['name'];
const BUILTIN_NAMES = BUILTIN_DETECTORS.map((d) => d.name) as [BuiltinName, ...BuiltinName[]];
const SECRETS = new Set<string>([
  'private_key',
  'aws_access_key',
  'jwt',
  'bearer_token',
  'api_key',
]);

const validRegex = z.string().refine((s) => {
  try {
    new RegExp(s, 'g');
    return true;
  } catch {
    return false;
  }
}, 'invalid regular expression');

/** Inputs are never rewritten (that would break legitimate calls): block or allow. Outputs can be redacted. */
const Actions = z.strictObject({
  input: z.enum(['block', 'allow']).optional(),
  output: z.enum(['redact', 'block', 'allow']).optional(),
});

export const RedactionSchema = z
  .strictObject({
    detectors: z.partialRecord(z.enum(BUILTIN_NAMES), Actions).default({}),
    custom: z
      .array(
        Actions.extend({
          name: z.string().regex(/^[a-z][a-z0-9_]*$/),
          pattern: validRegex,
        }),
      )
      .default([]),
  })
  .default({ detectors: {}, custom: [] });

export type RedactionConfig = z.infer<typeof RedactionSchema>;

interface ActiveDetector extends Detector {
  input: 'block' | 'allow';
  output: 'redact' | 'block' | 'allow';
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' &&
  v !== null &&
  [Object.prototype, null].includes(Object.getPrototypeOf(v) as object | null);

export class Redactor {
  readonly #detectors: ActiveDetector[];

  constructor(config: RedactionConfig = { detectors: {}, custom: [] }) {
    // Defaults: secrets are blocked on input; everything is redacted on output and in logs.
    const builtins = BUILTIN_DETECTORS.map(
      (d): ActiveDetector => ({
        ...d,
        input: config.detectors[d.name]?.input ?? (SECRETS.has(d.name) ? 'block' : 'allow'),
        output: config.detectors[d.name]?.output ?? 'redact',
      }),
    );
    const custom = config.custom.map(
      (c): ActiveDetector => ({
        name: c.name,
        pattern: new RegExp(c.pattern, 'g'),
        input: c.input ?? 'allow',
        output: c.output ?? 'redact',
      }),
    );
    this.#detectors = [...builtins, ...custom];
  }

  /** Replaces every match of `detectors` in every string inside `value`, object keys included (plain objects/arrays only). */
  #scan(value: unknown, detectors: ActiveDetector[], found: Set<string>): unknown {
    if (typeof value === 'string') {
      let s = value;
      for (const d of detectors)
        s = s.replace(d.pattern, (m) => {
          if (d.validate && !d.validate(m)) return m;
          found.add(d.name);
          return `[REDACTED:${d.name}]`;
        });
      return s;
    }
    if (Array.isArray(value)) return value.map((v) => this.#scan(v, detectors, found));
    if (value instanceof Error) {
      const copy = new Error(this.#scan(value.message, detectors, found) as string);
      copy.name = value.name;
      copy.stack = this.#scan(value.stack, detectors, found) as string | undefined;
      return copy;
    }
    // Class instances (e.g. HTTP requests in log calls) are left alone: they can be cyclic, and serializers trim them.
    if (!isPlainObject(value)) return value;
    // Keys can carry secrets too. Keys that redact to the same text get `#2`, `#3`...: no entry is lost.
    const seen = new Map<string, number>();
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => {
        const key = this.#scan(k, detectors, found) as string;
        const n = (seen.get(key) ?? 0) + 1;
        seen.set(key, n);
        return [n === 1 ? key : `${key}#${n}`, this.#scan(v, detectors, found)];
      }),
    );
  }

  /** Every detector applied: for logs and audit copies, regardless of the configured actions. */
  redact<T>(value: T): { redacted: T; found: string[] } {
    const found = new Set<string>();
    return { redacted: this.#scan(value, this.#detectors, found) as T, found: [...found] };
  }

  /** Tool input: which detectors with action `block` fired, plus a fully redacted copy for the audit log. */
  inspectInput(args: Record<string, unknown>): {
    blocked: string[];
    redacted: Record<string, unknown>;
  } {
    const { redacted, found } = this.redact(args);
    const blocking = new Set(this.#detectors.filter((d) => d.input === 'block').map((d) => d.name));
    return { blocked: found.filter((n) => blocking.has(n)), redacted };
  }

  /** Tool output: `redact` detectors rewritten, `block` detectors reported. `allow` detectors pass through. */
  inspectOutput<T>(result: T): { blocked: string[]; redacted: T } {
    const found = new Set<string>();
    const active = this.#detectors.filter((d) => d.output !== 'allow');
    const redacted = this.#scan(result, active, found) as T;
    const blocking = new Set(active.filter((d) => d.output === 'block').map((d) => d.name));
    return { blocked: [...found].filter((n) => blocking.has(n)), redacted };
  }
}

import { readFileSync, unwatchFile, watchFile } from 'node:fs';
import type { FastifyBaseLogger } from 'fastify';
import { expandEnv } from './config.ts';
import { type PolicyEngine, YamlPolicyEngine } from './policy.ts';

/** A policy lifecycle event, recorded in the audit trail. `error` set means the new file was rejected. */
export interface PolicyChange {
  version: string;
  previousVersion: string | null;
  error?: string;
}

export interface PolicyStoreOptions {
  pollMs?: number;
  onChange?: (change: PolicyChange) => void;
}

/**
 * Holds the live policy and hot-reloads it when the file changes. Polling (fs.watchFile) rather than fs.watch:
 * it survives editors' atomic replace and Docker bind mounts. An invalid new file keeps the last good policy.
 */
export class PolicyStore {
  #engine: PolicyEngine;
  readonly #path: string;
  readonly #log: FastifyBaseLogger;
  readonly #onChange: (change: PolicyChange) => void;

  /** Throws if the initial policy is invalid: the gateway must not start without a valid policy. */
  constructor(
    path: string,
    log: FastifyBaseLogger,
    { pollMs = 1000, onChange = () => undefined }: PolicyStoreOptions = {},
  ) {
    this.#path = path;
    this.#log = log;
    this.#onChange = onChange;
    this.#engine = new YamlPolicyEngine(this.#read());
    log.info({ policyVersion: this.#engine.version, path }, 'policy loaded');
    onChange({ version: this.#engine.version, previousVersion: null });
    watchFile(path, { interval: pollMs }, () => {
      this.reload();
    });
  }

  /** `${NAME}` placeholders are expanded, e.g. agent ids that only exist after deployment (Cognito client ids). */
  #read(): string {
    return expandEnv(readFileSync(this.#path, 'utf8'), process.env);
  }

  get engine(): PolicyEngine {
    return this.#engine;
  }

  reload(): void {
    const previous = this.#engine.version;
    try {
      this.#engine = new YamlPolicyEngine(this.#read());
      if (this.#engine.version === previous) return;
      this.#log.info(
        { policyVersion: this.#engine.version, previousVersion: previous },
        'policy reloaded',
      );
      this.#onChange({ version: this.#engine.version, previousVersion: previous });
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err);
      this.#log.error(
        { previousVersion: previous, err: error },
        'policy reload rejected; keeping the previous policy',
      );
      this.#onChange({ version: previous, previousVersion: previous, error });
    }
  }

  close(): void {
    unwatchFile(this.#path);
  }
}

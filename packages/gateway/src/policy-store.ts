import { readFileSync, unwatchFile, watchFile } from 'node:fs';
import type { FastifyBaseLogger } from 'fastify';
import { YamlPolicyEngine, type PolicyEngine } from './policy.ts';

/**
 * Holds the live policy and hot-reloads it when the file changes. Polling (fs.watchFile) rather than fs.watch:
 * it survives editors' atomic replace and Docker bind mounts. An invalid new file keeps the last good policy.
 */
export class PolicyStore {
  #engine: PolicyEngine;
  readonly #path: string;
  readonly #log: FastifyBaseLogger;

  /** Throws if the initial policy is invalid: the gateway must not start without a valid policy. */
  constructor(path: string, log: FastifyBaseLogger, pollMs = 1000) {
    this.#path = path;
    this.#log = log;
    this.#engine = new YamlPolicyEngine(readFileSync(path, 'utf8'));
    log.info({ policyVersion: this.#engine.version, path }, 'policy loaded');
    watchFile(path, { interval: pollMs }, () => {
      this.reload();
    });
  }

  get engine(): PolicyEngine {
    return this.#engine;
  }

  reload(): void {
    const previous = this.#engine.version;
    try {
      this.#engine = new YamlPolicyEngine(readFileSync(this.#path, 'utf8'));
      if (this.#engine.version !== previous)
        // shortcut: logged only; M4 also writes this to the audit trail.
        this.#log.info({ policyVersion: this.#engine.version, previousVersion: previous }, 'policy reloaded');
    } catch (err) {
      this.#log.error(
        { previousVersion: previous, err: err instanceof Error ? err.message : String(err) },
        'policy reload rejected; keeping the previous policy',
      );
    }
  }

  close(): void {
    unwatchFile(this.#path);
  }
}

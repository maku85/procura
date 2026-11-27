import { createClient } from 'redis';
import type { QuotaStore } from './quota.ts';

export class RedisQuotaStore implements QuotaStore {
  readonly #client;

  /** `password`: Redis AUTH token kept out of the URL (ElastiCache: injected from Secrets Manager). */
  constructor(url: string, onError: (err: Error) => void, password?: string) {
    this.#client = createClient({
      url,
      ...(password && { password }),
      // Fail fast while disconnected instead of queueing: the gateway then denies the call (fail closed).
      disableOfflineQueue: true,
      socket: { connectTimeout: 2000 },
    });
    this.#client.on('error', onError); // without a listener, a lost connection would crash the process
  }

  /**
   * The client retries forever in the background, so connect() alone never rejects on an unreachable server.
   * Bound it: at startup we would rather exit (and be restarted) than hang without ever becoming healthy.
   */
  async connect(timeoutMs = 5000): Promise<void> {
    await Promise.race([
      this.#client.connect(),
      new Promise((_, reject) =>
        setTimeout(() => {
          reject(new Error(`redis not reachable within ${timeoutMs} ms`));
        }, timeoutMs).unref(),
      ),
    ]);
  }

  async increment(key: string, ttlSeconds: number): Promise<number> {
    // INCR + EXPIRE NX in one transaction: the TTL is set once, by the first increment of the window.
    const [count] = await this.#client.multi().incr(key).expire(key, ttlSeconds, 'NX').exec();
    return Number(count);
  }

  async setOnce(key: string, ttlSeconds: number): Promise<boolean> {
    return (
      (await this.#client.set(key, '1', {
        condition: 'NX',
        expiration: { type: 'EX', value: ttlSeconds },
      })) === 'OK'
    );
  }

  async close(): Promise<void> {
    if (this.#client.isOpen) await this.#client.close();
    else this.#client.destroy(); // stop background reconnection attempts
  }
}

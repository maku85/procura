import { buildApp } from './app.ts';
import { PostgresAuditSink } from './audit/postgres.ts';
import { loadConfig } from './config.ts';
import { RedisQuotaStore } from './quota-redis.ts';

const { PROCURA_DATABASE_URL, PROCURA_AUDIT_HASH_KEY, PROCURA_REDIS_URL } = process.env;
if (!PROCURA_DATABASE_URL || !PROCURA_AUDIT_HASH_KEY)
  throw new Error('set PROCURA_DATABASE_URL and PROCURA_AUDIT_HASH_KEY');

const config = loadConfig(process.env.PROCURA_CONFIG ?? 'gateway.yaml');
let quotaStore: RedisQuotaStore | undefined;
if (config.quotas.rules.length > 0) {
  if (!PROCURA_REDIS_URL) throw new Error('quota rules are configured: set PROCURA_REDIS_URL');
  quotaStore = new RedisQuotaStore(PROCURA_REDIS_URL, (err) => {
    console.error(JSON.stringify({ level: 50, msg: 'redis error', err: err.message }));
  });
  await quotaStore.connect();
}
const app = buildApp(config, {
  audit: new PostgresAuditSink(PROCURA_DATABASE_URL),
  inputHashKey: PROCURA_AUDIT_HASH_KEY,
  ...(quotaStore && { quotaStore }),
});
app.addHook('onClose', async () => {
  await quotaStore?.close();
});
await app.listen({ host: config.host, port: config.port });

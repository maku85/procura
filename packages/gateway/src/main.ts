import { buildApp } from './app.ts';
import { PostgresAuditSink } from './audit/postgres.ts';
import { loadConfig } from './config.ts';
import { RedisQuotaStore } from './quota-redis.ts';
import { startTelemetry } from './telemetry.ts';

const {
  PROCURA_DATABASE_URL,
  PROCURA_AUDIT_HASH_KEY,
  PROCURA_REDIS_URL,
  PROCURA_REDIS_PASSWORD,
  PGHOST,
} = process.env;
// The audit DB: a URL, or the standard PG* variables (how ECS injects Secrets Manager values).
if (!(PROCURA_DATABASE_URL || PGHOST) || !PROCURA_AUDIT_HASH_KEY)
  throw new Error('set PROCURA_DATABASE_URL (or PGHOST and friends) and PROCURA_AUDIT_HASH_KEY');

// Before buildApp: metric instruments bind to the global meter provider when the app is built.
const endpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT;
const telemetry = endpoint
  ? startTelemetry({
      endpoint,
      serviceName: process.env.OTEL_SERVICE_NAME ?? 'procura-gateway',
      metricIntervalMs: Number(process.env.OTEL_METRIC_EXPORT_INTERVAL ?? 15_000),
    })
  : undefined;

const config = loadConfig(process.env.PROCURA_CONFIG ?? 'gateway.yaml');
let quotaStore: RedisQuotaStore | undefined;
if (config.quotas.rules.length > 0) {
  if (!PROCURA_REDIS_URL) throw new Error('quota rules are configured: set PROCURA_REDIS_URL');
  quotaStore = new RedisQuotaStore(
    PROCURA_REDIS_URL,
    (err) => {
      console.error(JSON.stringify({ level: 50, msg: 'redis error', err: err.message }));
    },
    PROCURA_REDIS_PASSWORD,
  );
  await quotaStore.connect();
}
const app = buildApp(config, {
  audit: new PostgresAuditSink(PROCURA_DATABASE_URL),
  inputHashKey: PROCURA_AUDIT_HASH_KEY,
  ...(quotaStore && { quotaStore }),
});
app.addHook('onClose', async () => {
  await quotaStore?.close();
  await telemetry?.shutdown(); // flush pending spans and metrics
});
for (const signal of ['SIGTERM', 'SIGINT'] as const)
  process.once(signal, () => {
    void app.close().then(() => process.exit(0));
  });
await app.listen({ host: config.host, port: config.port });

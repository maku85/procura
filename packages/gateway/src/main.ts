import { buildApp } from './app.ts';
import { PostgresAuditSink } from './audit/postgres.ts';
import { loadConfig } from './config.ts';

const { PROCURA_DATABASE_URL, PROCURA_AUDIT_HASH_KEY } = process.env;
if (!PROCURA_DATABASE_URL || !PROCURA_AUDIT_HASH_KEY)
  throw new Error('set PROCURA_DATABASE_URL and PROCURA_AUDIT_HASH_KEY');

const config = loadConfig(process.env.PROCURA_CONFIG ?? 'gateway.yaml');
const app = buildApp(config, {
  audit: new PostgresAuditSink(PROCURA_DATABASE_URL),
  inputHashKey: PROCURA_AUDIT_HASH_KEY,
});
await app.listen({ host: config.host, port: config.port });

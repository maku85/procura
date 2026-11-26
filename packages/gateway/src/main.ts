import { buildApp } from './app.ts';
import { loadConfig } from './config.ts';

const config = loadConfig(process.env.PROCURA_CONFIG ?? 'gateway.yaml');
const app = buildApp(config);
await app.listen({ host: config.host, port: config.port });

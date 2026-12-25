import { createRemoteJWKSet } from 'jose';
import { createCustomersServer } from './customers.ts';
import { createNotesServer } from './notes.ts';
import { type ServeAuth, serve } from './serve.ts';

const factories = { notes: createNotesServer, customers: createCustomersServer };
const name = process.argv[2];
if (name !== 'notes' && name !== 'customers') {
  console.error('usage: node src/main.ts <notes|customers>');
  process.exit(1);
}
const { PORT, ALLOWED_HOSTS, AUTH_ISSUER, AUTH_JWKS_URL } = process.env;
// Fail closed: auth is on unless explicitly disabled.
let auth: ServeAuth | undefined;
if (process.env.AUTH_DISABLED !== 'true') {
  if (!AUTH_ISSUER || !AUTH_JWKS_URL)
    throw new Error('set AUTH_ISSUER and AUTH_JWKS_URL (or AUTH_DISABLED=true)');
  auth = { issuer: AUTH_ISSUER, audience: name, jwks: createRemoteJWKSet(new URL(AUTH_JWKS_URL)) };
}
await serve(
  factories[name],
  Number(PORT ?? 3000),
  (ALLOWED_HOSTS ?? 'localhost,127.0.0.1').split(','),
  auth,
);
console.log(
  JSON.stringify({ msg: 'listening', server: name, port: PORT ?? 3000, auth: Boolean(auth) }),
);

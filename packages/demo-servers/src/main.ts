import { createCustomersServer } from './customers.ts';
import { createNotesServer } from './notes.ts';
import { serve } from './serve.ts';

const factories = { notes: createNotesServer, customers: createCustomersServer };
const name = process.argv[2];
if (name !== 'notes' && name !== 'customers') {
  console.error('usage: node src/main.ts <notes|customers>');
  process.exit(1);
}
const port = Number(process.env.PORT ?? 3000);
const allowedHosts = (process.env.ALLOWED_HOSTS ?? 'localhost,127.0.0.1').split(',');
await serve(factories[name], port, allowedHosts);
console.log(JSON.stringify({ msg: 'listening', server: name, port }));

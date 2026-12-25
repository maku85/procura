import { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { notFound, text } from './serve.ts';

// Fake PII for the redaction demo. IBANs are the standard documentation examples; phones use the 555 range.
const customers = [
  {
    id: 'c1',
    name: 'Ada Rossi',
    email: 'ada.rossi@example.com',
    iban: 'GB82WEST12345698765432',
    phone: '+1 202-555-0143',
  },
  {
    id: 'c2',
    name: 'Luca Bianchi',
    email: 'luca.bianchi@example.org',
    iban: 'DE89370400440532013000',
    phone: '+1 202-555-0178',
  },
  {
    id: 'c3',
    name: 'Mia Verdi',
    email: 'mia.verdi@example.net',
    iban: 'FR1420041010050500013M02606',
    phone: '+1 202-555-0119',
  },
];

export function createCustomersServer(): McpServer {
  const server = new McpServer({ name: 'customers', version: '0.1.0' });

  server.registerTool(
    'get_customer',
    { description: 'Get a customer by id', inputSchema: z.object({ id: z.string() }) },
    ({ id }) => {
      const customer = customers.find((c) => c.id === id);
      return customer ? text(customer) : notFound(`customer ${id}`);
    },
  );

  server.registerTool(
    'search',
    {
      description: 'Search customers by name',
      inputSchema: z.object({ query: z.string().min(1) }),
    },
    ({ query }) =>
      text(customers.filter((c) => c.name.toLowerCase().includes(query.toLowerCase()))),
  );

  return server;
}

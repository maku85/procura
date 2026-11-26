import { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { notFound, text } from './serve.ts';

interface Note {
  id: string;
  title: string;
  body: string;
}

// Module-level so it survives the per-request server instances of the stateless transport.
const notes = new Map<string, Note>([['n1', { id: 'n1', title: 'Welcome', body: 'First note' }]]);
let nextId = 2;

export function createNotesServer(): McpServer {
  const server = new McpServer({ name: 'notes', version: '0.0.0' });

  server.registerTool(
    'read_note',
    { description: 'Read a note by id', inputSchema: z.object({ id: z.string() }) },
    ({ id }) => {
      const note = notes.get(id);
      return note ? text(note) : notFound(`note ${id}`);
    },
  );

  server.registerTool(
    'create_note',
    {
      description: 'Create a note',
      inputSchema: z.object({ title: z.string().max(200), body: z.string().max(10_000) }),
    },
    ({ title, body }) => {
      const note = { id: `n${nextId++}`, title, body };
      notes.set(note.id, note);
      return text(note);
    },
  );

  server.registerTool(
    'delete_note',
    { description: 'Delete a note by id', inputSchema: z.object({ id: z.string() }) },
    ({ id }) => (notes.delete(id) ? text({ deleted: id }) : notFound(`note ${id}`)),
  );

  return server;
}

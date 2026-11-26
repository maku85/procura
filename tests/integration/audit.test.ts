// Runs against the Compose stack: the append-only guarantees are enforced by Postgres, so test them there.
import { execFileSync } from 'node:child_process';
import pg from 'pg';
import { beforeAll, describe, expect, it } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { agentToken, delegatedToken } from '../../packages/demo-agent/src/keycloak.ts';
import { verifyChain } from '../../packages/gateway/src/audit/chain.ts';
import { readChain } from '../../packages/gateway/src/audit/postgres.ts';

const DB = 'postgres://%s@localhost:5432/procura';
const url = (creds: string) => DB.replace('%s', creds);
const ADMIN = url('procura:procura');
const GATEWAY = url('procura_gateway:gateway-db-demo');
const AUDITOR = url('procura_auditor:auditor-db-demo');

async function asRole(connectionString: string, sql: string) {
  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    return await client.query(sql);
  } finally {
    await client.end();
  }
}

async function call(token: string, name: string, args: Record<string, unknown>) {
  const client = new Client({ name: 'it', version: '0.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://localhost:3000/mcp'), {
      authProvider: { token: () => Promise.resolve(token) },
    }),
  );
  await client.callTool({ name, arguments: args });
  await client.close();
}

const cli = (...args: string[]) =>
  execFileSync('node', ['packages/gateway/src/cli.ts', ...args], {
    env: { ...process.env, PROCURA_AUDITOR_DATABASE_URL: AUDITOR },
    encoding: 'utf8',
  });

let since: string;
beforeAll(async () => {
  since = new Date(Date.now() - 1000).toISOString();
  await call(await delegatedToken('agent-support', 'alice'), 'customers__get_customer', { id: 'c1' });
  await call(await agentToken('agent-support'), 'notes__delete_note', { id: 'n1' });
});

describe('append-only enforcement', () => {
  it.each([
    ['UPDATE', 'UPDATE audit_events SET reason = $$x$$'],
    ['DELETE', 'DELETE FROM audit_events'],
    ['TRUNCATE', 'TRUNCATE audit_events'],
  ])('the gateway role cannot %s', async (_op, sql) => {
    await expect(asRole(GATEWAY, sql)).rejects.toThrow(/permission denied/);
  });

  it('the auditor role cannot write', async () => {
    await expect(
      asRole(
        AUDITOR,
        "INSERT INTO audit_events (occurred_at, event_type, prev_hash, row_hash) VALUES (now(), 'tool_call', 'x', 'y')",
      ),
    ).rejects.toThrow(/permission denied/);
  });

  it.each([
    ['UPDATE', 'UPDATE audit_events SET reason = $$x$$'],
    ['DELETE', 'DELETE FROM audit_events'],
    ['TRUNCATE', 'TRUNCATE audit_events'],
  ])('even the owner cannot %s while the triggers are in place', async (_op, sql) => {
    await expect(asRole(ADMIN, sql)).rejects.toThrow(/append-only/);
  });
});

describe('hash chain', () => {
  it('the live chain verifies', async () => {
    expect(cli('audit', 'verify')).toMatch(/^OK: \d+ events, chain intact/);
  });

  it('detects tampering by an owner who disables the triggers (inside a rolled-back transaction)', async () => {
    const client = new pg.Client({ connectionString: ADMIN });
    await client.connect();
    try {
      await client.query('BEGIN');
      await client.query('ALTER TABLE audit_events DISABLE TRIGGER USER');
      await client.query(
        "UPDATE audit_events SET decision = 'allow' WHERE id = (SELECT max(id) FROM audit_events WHERE decision = 'deny')",
      );
      expect(verifyChain(await readChain(client))).toMatchObject({
        ok: false,
        problem: 'row content does not match row_hash',
      });
    } finally {
      await client.query('ROLLBACK');
      await client.end();
    }
    const pool = new pg.Pool({ connectionString: AUDITOR, max: 1 });
    expect(verifyChain(await readChain(pool)).ok).toBe(true);
    await pool.end();
  });
});

describe('audit query CLI', () => {
  it('shows what agent-support did for alice', () => {
    const lines = cli(
      'audit',
      'query',
      '--agent',
      'agent-support',
      '--user',
      'alice',
      '--from',
      since,
      '--json',
    )
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines).toContainEqual(
      expect.objectContaining({
        agentId: 'agent-support',
        userName: 'alice',
        tool: 'customers__get_customer',
        decision: 'allow',
        outcome: 'success',
      }),
    );
    expect(lines.every((l) => l.userName === 'alice')).toBe(true);
  });

  it('--user none shows the agent acting alone, including denials with their reason', () => {
    const out = cli('audit', 'query', '--agent', 'agent-support', '--user', 'none', '--from', since);
    expect(out).toContain('notes__delete_note  deny [no-writes-without-user]');
    expect(out).toContain('"Write operations require a delegated human user"');
  });

  it('records the policy loaded at gateway startup', () => {
    expect(cli('audit', 'query', '--type', 'policy_reload')).toContain('policy_reload');
  });

  it('rejects an invalid date', () => {
    expect(() => cli('audit', 'query', '--from', 'yesterday-ish')).toThrow();
  });
});

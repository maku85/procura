import pg from 'pg';
import {
  type AuditEvent,
  type ChainedRow,
  COLUMNS,
  computeRowHash,
  GENESIS_HASH,
} from './chain.ts';

/** Where the gateway sends audit events. Postgres in production; an in-memory sink in unit tests. */
export interface AuditSink {
  write(event: AuditEvent): Promise<void>;
  close(): Promise<void>;
}

const LOCK_KEY = 0x70726f63; // "proc": serializes appends so each row chains onto the true previous head
const JSONB = new Set(['input_redacted', 'output_redacted']);

export class PostgresAuditSink implements AuditSink {
  readonly #pool: pg.Pool;
  /** Without a connection string, node-postgres reads the standard PG* variables (PGHOST, PGUSER, ...). */
  constructor(connectionString?: string) {
    this.#pool = new pg.Pool({ ...(connectionString && { connectionString }), max: 4 });
  }

  async write(event: AuditEvent): Promise<void> {
    const client = await this.#pool.connect();
    try {
      await client.query('BEGIN');
      // shortcut: one global lock caps audit throughput (~1-2k rows/s); shard chains per gateway instance to scale.
      await client.query('SELECT pg_advisory_xact_lock($1)', [LOCK_KEY]);
      const head = await client.query<{ row_hash: string }>(
        'SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1',
      );
      const prevHash = head.rows[0]?.row_hash ?? GENESIS_HASH;
      const columns = COLUMNS.map(([, col]) => col);
      const values = COLUMNS.map(([key, col]) => {
        const v = event[key] ?? null;
        return JSONB.has(col) && v !== null ? JSON.stringify(v) : v;
      });
      await client.query(
        `INSERT INTO audit_events (${columns.join(', ')}, prev_hash, row_hash)
         VALUES (${columns.map((_, i) => `$${i + 1}`).join(', ')}, $${columns.length + 1}, $${columns.length + 2})`,
        [...values, prevHash, computeRowHash(prevHash, event)],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  close(): Promise<void> {
    return this.#pool.end();
  }
}

type Row = Record<string, unknown> & { id: string; prev_hash: string; row_hash: string };

export function rowToChained(row: Row): ChainedRow {
  const event = Object.fromEntries(
    COLUMNS.map(([key, col]) => {
      const v = row[col] ?? null;
      return [key, v instanceof Date ? v.toISOString() : v];
    }),
  ) as unknown as AuditEvent;
  return { id: Number(row.id), event, prevHash: row.prev_hash, rowHash: row.row_hash };
}

export interface AuditQuery {
  agent?: string;
  /** Matches user_name or user_id; the literal `none` matches agent-alone events. */
  user?: string;
  from?: Date;
  to?: Date;
  eventType?: string;
}

export async function queryEvents(
  db: pg.ClientBase | pg.Pool,
  q: AuditQuery,
): Promise<ChainedRow[]> {
  const where: string[] = [];
  const params: unknown[] = [];
  const add = (sql: string, value: unknown) => {
    params.push(value);
    where.push(sql.replaceAll('?', `$${params.length}`));
  };
  if (q.agent) add('agent_id = ?', q.agent);
  if (q.user === 'none') where.push('user_id IS NULL');
  else if (q.user) add('(user_name = ? OR user_id = ?)', q.user);
  if (q.from) add('occurred_at >= ?', q.from);
  if (q.to) add('occurred_at < ?', q.to);
  if (q.eventType) add('event_type = ?', q.eventType);
  const sql = `SELECT * FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id`;
  return (await db.query<Row>(sql, params)).rows.map(rowToChained);
}

/** shortcut: loads the whole table into memory; stream with a cursor once the log outgrows RAM. */
export async function readChain(db: pg.ClientBase | pg.Pool): Promise<ChainedRow[]> {
  return (await db.query<Row>('SELECT * FROM audit_events ORDER BY id')).rows.map(rowToChained);
}

import { readdirSync, readFileSync } from 'node:fs';
import pg from 'pg';

const DIR = new URL('./migrations/', import.meta.url);

/**
 * Applies pending numbered SQL migrations (each in its own transaction), then sets the passwords of the
 * least-privilege roles from the environment. Runs as the database owner, never as the gateway.
 */
export async function migrate(
  adminUrl: string | undefined,
  passwords: Record<string, string>,
  log = console.log,
): Promise<void> {
  // Without a URL, node-postgres reads PG* variables (how ECS injects the RDS master secret).
  const client = new pg.Client(adminUrl ? { connectionString: adminUrl } : {});
  await client.connect();
  try {
    await client.query(
      'CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())',
    );
    const applied = new Set(
      (await client.query<{ version: string }>('SELECT version FROM schema_migrations')).rows.map(
        (r) => r.version,
      ),
    );
    for (const file of readdirSync(DIR)
      .filter((f) => f.endsWith('.sql'))
      .sort()) {
      if (applied.has(file)) continue;
      await client.query('BEGIN');
      try {
        await client.query(readFileSync(new URL(file, DIR), 'utf8'));
        await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [file]);
        await client.query('COMMIT');
        log(`applied ${file}`);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }
    for (const [role, password] of Object.entries(passwords)) {
      // ALTER ROLE takes no bind parameters: escape both identifier and literal.
      await client.query(
        `ALTER ROLE ${client.escapeIdentifier(role)} PASSWORD ${client.escapeLiteral(password)}`,
      );
    }
  } finally {
    await client.end();
  }
}

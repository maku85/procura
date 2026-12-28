// procura CLI: `migrate`, `audit query`, `audit verify`. Connection strings come from the environment.
import { parseArgs } from 'node:util';
import pg from 'pg';
import { callsWithoutOutcome, containsHead, verifyChain } from './audit/chain.ts';
import { migrate } from './audit/migrate.ts';
import { type AuditQuery, queryEvents, readChain } from './audit/postgres.ts';

const USAGE = `usage:
  procura migrate                    (PROCURA_ADMIN_DATABASE_URL, PROCURA_GATEWAY_DB_PASSWORD, PROCURA_AUDITOR_DB_PASSWORD)
  procura audit query [--agent ID] [--user NAME|none] [--from ISO] [--to ISO] [--type TYPE] [--json]
  procura audit verify [--expect-head HASH]   HASH: a head printed by an earlier verify, kept outside the database
                                     (both audit commands use PROCURA_AUDITOR_DATABASE_URL: read-only)`;

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set\n${USAGE}`);
  return value;
}

function date(value: string | undefined, flag: string): Date | undefined {
  if (value === undefined) return undefined;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) throw new Error(`--${flag}: not a date: ${value}`);
  return d;
}

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    agent: { type: 'string' },
    user: { type: 'string' },
    from: { type: 'string' },
    to: { type: 'string' },
    type: { type: 'string' },
    json: { type: 'boolean', default: false },
    'expect-head': { type: 'string' },
  },
});
const command = positionals.join(' ');
const expectHead = values['expect-head'];
// Also catches an empty value (e.g. a missing anchor file): it must not silently skip the check.
if (expectHead !== undefined && !/^[0-9a-f]{64}$/.test(expectHead))
  throw new Error(`--expect-head: not a head hash (64 lowercase hex digits): "${expectHead}"`);

if (command === 'migrate') {
  // PROCURA_ADMIN_DATABASE_URL, or the standard PG* variables (e.g. the RDS master secret on ECS).
  await migrate(process.env.PROCURA_ADMIN_DATABASE_URL, {
    procura_gateway: env('PROCURA_GATEWAY_DB_PASSWORD'),
    procura_auditor: env('PROCURA_AUDITOR_DB_PASSWORD'),
  });
  console.log('migrations up to date');
} else if (command === 'audit query' || command === 'audit verify') {
  const pool = new pg.Pool({ connectionString: env('PROCURA_AUDITOR_DATABASE_URL') });
  try {
    if (command === 'audit verify') {
      const rows = await readChain(pool);
      const result = verifyChain(rows);
      if (result.ok && expectHead !== undefined && !containsHead(rows, expectHead)) {
        console.error(
          `TAMPERED: expected head ${expectHead} is not in the chain (${result.rows} events, head ${result.head}): rows were rewritten or truncated`,
        );
        process.exitCode = 2;
      } else if (result.ok) {
        console.log(`OK: ${result.rows} events, chain intact. Head: ${result.head}`);
        if (expectHead !== undefined) console.log(`Expected head found: ${expectHead}`);
        // Not tampering: calls forwarded upstream whose outcome row is missing (lost, or still in flight).
        const open = callsWithoutOutcome(rows);
        if (open.length > 0)
          console.log(
            `WARNING: ${open.length} forwarded call(s) without a recorded outcome: event id ${open.map((r) => r.id).join(', ')}`,
          );
      } else {
        console.error(
          `TAMPERED: ${result.problem} at event id ${result.brokenAtId} (${result.rows} events verified before it)`,
        );
        process.exitCode = 2;
      }
    } else {
      const q: AuditQuery = {};
      if (values.agent) q.agent = values.agent;
      if (values.user) q.user = values.user;
      if (values.type) q.eventType = values.type;
      const from = date(values.from, 'from');
      const to = date(values.to, 'to');
      if (from) q.from = from;
      if (to) q.to = to;
      for (const { id, event: e } of await queryEvents(pool, q)) {
        if (values.json) {
          console.log(JSON.stringify({ id, ...e }));
          continue;
        }
        const user = e.userName ?? e.userId;
        const who = e.agentId ? (user ? `${e.agentId} for ${user}` : `${e.agentId} (alone)`) : '-';
        const what = e.eventType.startsWith('tool_call')
          ? (e.tool ?? '')
          : `policy ${e.policyVersion ?? ''}`;
        const decision = e.decision
          ? `${e.decision}${e.policyRuleId ? ` [${e.policyRuleId}]` : ''}`
          : '';
        const result = [e.outcome, e.errorCode, e.latencyMs === null ? null : `${e.latencyMs}ms`]
          .filter(Boolean)
          .join(' ');
        console.log(
          [
            `#${id}`,
            e.occurredAt,
            e.eventType,
            who,
            what,
            decision,
            result,
            e.decision === 'deny' ? `"${e.reason ?? ''}"` : '',
          ]
            .filter(Boolean)
            .join('  '),
        );
      }
    }
  } finally {
    await pool.end();
  }
} else {
  console.error(USAGE);
  process.exitCode = 1;
}

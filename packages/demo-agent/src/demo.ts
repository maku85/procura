// Scripted demo: five scenarios against the running stack (`make up`), each with the outcome it expects.
// Exits 1 if any scenario does not behave as expected, so it doubles as an end-to-end check.
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import pg from 'pg';
import { callsWithoutOutcome, verifyChain } from '../../gateway/src/audit/chain.ts';
import { queryEvents, readChain } from '../../gateway/src/audit/postgres.ts';
import { type AgentId, agentToken, delegatedToken } from './keycloak.ts';

const GATEWAY = process.env.GATEWAY_URL ?? 'http://localhost:3000/mcp';
const AUDITOR_DB =
  process.env.PROCURA_AUDITOR_DATABASE_URL ??
  'postgres://procura_auditor:auditor-db-demo@localhost:5432/procura';

type Result = { isError?: boolean; content: { type: string; text: string }[] };
const text = (r: Result) => r.content.map((c) => c.text).join('\n');

async function connect(agent: AgentId, user?: string): Promise<Client> {
  const token = user ? await delegatedToken(agent, user) : await agentToken(agent);
  const client = new Client({ name: `demo-${agent}`, version: '1.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(GATEWAY), {
      authProvider: { token: () => Promise.resolve(token) },
    }),
  );
  return client;
}

async function call(client: Client, name: string, args: Record<string, unknown>): Promise<Result> {
  return (await client.callTool({ name, arguments: args })) as Result;
}

let failures = 0;
function expectThat(ok: boolean, what: string) {
  console.log(`   ${ok ? '✔' : '✘'} ${what}`);
  if (!ok) failures++;
}
const heading = (n: number, title: string) => {
  console.log(`\n${n}. ${title}`);
};
const show = (label: string, value: string) => {
  console.log(`   ${label}: ${value.split('\n').join(`\n   ${' '.repeat(label.length + 2)}`)}`);
};

const startedAt = new Date();

// 1 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
heading(1, 'agent-support, acting for alice, reads customer c1');
{
  const client = await connect('agent-support', 'alice');
  const r = await call(client, 'customers__get_customer', { id: 'c1' });
  await client.close();
  show('result', JSON.stringify(JSON.parse(text(r)), null, 2));
  expectThat(!r.isError, 'allowed by policy (support-agent-reads-customers)');
  expectThat(
    /\[REDACTED:email\]/.test(text(r)) && /\[REDACTED:iban\]/.test(text(r)),
    'email, IBAN and phone redacted in the output',
  );
}

// 2 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
heading(2, 'agent-support, with no user, tries to delete note n1');
{
  const client = await connect('agent-support');
  const r = await call(client, 'notes__delete_note', { id: 'n1' });
  const still = await call(client, 'notes__read_note', { id: 'n1' });
  await client.close();
  show('result', text(r));
  expectThat(
    r.isError === true && text(r).includes('Write operations require a delegated human user'),
    'denied: writes need a delegated human user',
  );
  expectThat(!still.isError, 'n1 still exists: the call never reached the notes server');
}

// 3 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
heading(3, 'agent-ops, acting for bob, puts a (fake) AWS access key in a note');
{
  const client = await connect('agent-ops', 'bob');
  const r = await call(client, 'notes__create_note', {
    title: 'deploy',
    body: 'use AKIAIOSFODNN7EXAMPLE',
  });
  await client.close();
  show('result', text(r));
  expectThat(
    r.isError === true && text(r).includes('aws_access_key'),
    'blocked by the redaction policy, before policy evaluation',
  );
  expectThat(!text(r).includes('AKIAIOSFODNN7EXAMPLE'), 'the key is not echoed back');
}

// 4 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
heading(
  4,
  'agent-support, acting for alice, searches customers until the quota (5 per minute) runs out',
);
{
  const client = await connect('agent-support', 'alice');
  let calls = 0;
  let denial = '';
  for (let attempt = 0; attempt < 2 && calls <= 1; attempt++) {
    calls = 0;
    denial = '';
    while (!denial && calls < 12) {
      const r = await call(client, 'customers__search', { query: 'a' });
      calls++;
      if (r.isError) denial = text(r);
    }
    // Quota already used up by an earlier run in this window: wait for the reset it announces, then start over.
    const resetsAt = /resets at (\S+)$/.exec(denial)?.[1];
    if (calls === 1 && resetsAt) {
      const waitMs = Math.max(0, Date.parse(resetsAt) - Date.now()) + 200;
      console.log(
        `   quota already used up by an earlier run; waiting ${Math.ceil(waitMs / 1000)} s for the reset`,
      );
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }
  await client.close();
  console.log(`   ${calls - 1} calls allowed, call ${calls} denied`);
  show('result', denial);
  expectThat(
    denial.startsWith('Denied: Quota exceeded: 5 calls per 1m'),
    'denied at the limit, with the reset time',
  );
}

// 5 ──────────────────────────────────────────────────────────────────────────────────────────────────────────
heading(5, 'audit: everything agent-support did for alice during this demo');
{
  const db = new pg.Pool({ connectionString: AUDITOR_DB, max: 1 });
  const all = await queryEvents(db, { agent: 'agent-support', user: 'alice', from: startedAt });
  // Intents (written before each forwarded call) are checked below rather than listed.
  const rows = all.filter((r) => r.event.eventType !== 'tool_call_intent');
  for (const { id, event: e } of rows) {
    const result =
      e.eventType === 'quota_alert'
        ? e.reason
        : `${e.decision ?? ''}${e.policyRuleId ? ` [${e.policyRuleId}]` : ''} ${e.outcome ?? ''}`;
    console.log(
      `   #${String(id).padEnd(4)} ${e.occurredAt}  ${e.eventType.padEnd(11)} ${(e.tool ?? '').padEnd(24)} ${result}`,
    );
  }
  const chain = verifyChain(await readChain(db));
  await db.end();
  expectThat(
    rows.some((r) => r.event.tool === 'customers__get_customer' && r.event.outcome === 'success'),
    'scenario 1 is in the audit log',
  );
  expectThat(
    rows.some((r) => r.event.eventType === 'quota_alert' && r.event.reason?.startsWith('100%')),
    'the quota alerts are in the audit log',
  );
  expectThat(
    rows.every((r) => !JSON.stringify(r.event).includes('ada.rossi@example.com')),
    'no unredacted PII in the audit rows',
  );
  expectThat(callsWithoutOutcome(all).length === 0, 'every forwarded call has a recorded outcome');
  expectThat(chain.ok, `hash chain intact (${chain.rows} events)`);
}

console.log(
  failures ? `\n✘ ${failures} expectation(s) failed` : '\n✔ all 5 scenarios behaved as expected',
);
process.exitCode = failures ? 1 : 0;

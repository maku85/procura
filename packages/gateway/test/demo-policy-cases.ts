// The demo policy's expected decisions, shared by the YAML engine test and the OPA parity test: both engines
// must decide every case identically (effect, rule and reason).
import type { Identity } from '../src/authn.ts';

export const who = (agentId: string, userName: string | null = null): Identity => ({
  agentId,
  userId: userName && `${userName}-uuid`,
  userName,
  scopes: [],
  tokenId: null,
  expiresAt: 0,
});

export interface DemoCase {
  label: string;
  identity: Identity;
  tool: string;
  /** undefined = listing (tools/list) */
  args: Record<string, unknown> | undefined;
  effect: 'allow' | 'deny';
  ruleId: string | null;
  reason?: string;
}

const supportAlice = who('agent-support', 'alice');

export const DEMO_CASES: DemoCase[] = [
  {
    label: 'agent-support for alice reads a customer',
    identity: supportAlice,
    tool: 'customers__get_customer',
    args: { id: 'c1' },
    effect: 'allow',
    ruleId: 'support-agent-reads-customers',
    reason: 'allowed by rule support-agent-reads-customers',
  },
  {
    label: 'agent-support for alice searches customers',
    identity: supportAlice,
    tool: 'customers__search',
    args: { query: 'a' },
    effect: 'allow',
    ruleId: 'support-agent-reads-customers',
  },
  {
    label: 'agent-support alone deletes a note',
    identity: who('agent-support'),
    tool: 'notes__delete_note',
    args: { id: 'n1' },
    effect: 'deny',
    ruleId: 'no-writes-without-user',
    reason: 'Write operations require a delegated human user',
  },
  {
    label: 'agent-ops alone creates a note',
    identity: who('agent-ops'),
    tool: 'notes__create_note',
    args: {},
    effect: 'deny',
    ruleId: 'no-writes-without-user',
  },
  {
    label: 'agent-ops for bob creates a note',
    identity: who('agent-ops', 'bob'),
    tool: 'notes__create_note',
    args: {},
    effect: 'allow',
    ruleId: 'agents-manage-notes-for-users',
  },
  {
    label: 'agent-ops alone reads a note',
    identity: who('agent-ops'),
    tool: 'notes__read_note',
    args: { id: 'n1' },
    effect: 'allow',
    ruleId: 'agents-read-notes-alone',
  },
  {
    label: 'unknown agent alone reads a note',
    identity: who('agent-x'),
    tool: 'notes__read_note',
    args: { id: 'n1' },
    effect: 'allow',
    ruleId: 'agents-read-notes-alone',
  },
  {
    label: 'agent-ops for alice reads customers (no rule)',
    identity: who('agent-ops', 'alice'),
    tool: 'customers__search',
    args: { query: 'a' },
    effect: 'deny',
    ruleId: null,
    reason: 'no rule allows this call (default deny)',
  },
  {
    label: 'agent-support for bob reads customers',
    identity: who('agent-support', 'bob'),
    tool: 'customers__search',
    args: { query: 'a' },
    effect: 'deny',
    ruleId: 'bob-no-customer-data',
    reason: 'bob is not authorized to access customer data',
  },
  {
    label: 'agent-support for alice reads c3 (legal hold)',
    identity: supportAlice,
    tool: 'customers__get_customer',
    args: { id: 'c3' },
    effect: 'deny',
    ruleId: 'restricted-customer',
    reason: 'Customer c3 is under legal hold',
  },
  {
    label: 'unknown agent for alice reads a note',
    identity: who('agent-x', 'alice'),
    tool: 'notes__read_note',
    args: { id: 'n1' },
    effect: 'deny',
    ruleId: null,
  },
  {
    label: 'glob is anchored (recreate is not create)',
    identity: who('agent-ops'),
    tool: 'notes__recreate_note',
    args: {},
    effect: 'deny',
    ruleId: null,
  },
  // Listing (tools/list): the conditional legal-hold deny must not hide get_customer.
  {
    label: 'listing: get_customer visible to agent-support for alice',
    identity: supportAlice,
    tool: 'customers__get_customer',
    args: undefined,
    effect: 'allow',
    ruleId: 'support-agent-reads-customers',
  },
  {
    label: 'listing: delete hidden from agent alone',
    identity: who('agent-support'),
    tool: 'notes__delete_note',
    args: undefined,
    effect: 'deny',
    ruleId: 'no-writes-without-user',
  },
  {
    label: 'listing: customers hidden from bob',
    identity: who('agent-support', 'bob'),
    tool: 'customers__search',
    args: undefined,
    effect: 'deny',
    ruleId: 'bob-no-customer-data',
  },
];

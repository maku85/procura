// The same demo policy, written for both engines, must decide every case identically.
// YAML runs in-process; Rego runs in the OPA container of the Compose stack.
import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { YamlPolicyEngine } from '../../packages/gateway/src/policy.ts';
import { OpaPolicyEngine } from '../../packages/gateway/src/policy-opa.ts';
import { DEMO_CASES } from '../../packages/gateway/test/demo-policy-cases.ts';

const yaml = new YamlPolicyEngine(readFileSync('deploy/local/config/policy.yaml', 'utf8'));
const opa = new OpaPolicyEngine({ url: 'http://localhost:8181', timeoutMs: 2000 });

beforeAll(async () => {
  for (let i = 0; i < 30; i++) {
    if ((await fetch('http://localhost:8181/health?bundles').catch(() => undefined))?.ok) return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('OPA not ready');
});

describe('YAML ↔ OPA parity on the demo policy', () => {
  it.each(DEMO_CASES)('$label', async ({ identity, tool, args, effect, ruleId, reason }) => {
    const input = args === undefined ? { identity, tool } : { identity, tool, args };
    const [y, o] = await Promise.all([yaml.evaluate(input), opa.evaluate(input)]);
    expect({ effect: o.effect, ruleId: o.ruleId, reason: o.reason }).toEqual({
      effect: y.effect,
      ruleId: y.ruleId,
      reason: y.reason,
    });
    expect(o).toMatchObject({ effect, ruleId, ...(reason && { reason }) });
  });

  it('OPA reports the version declared in the Rego', async () => {
    const d = await opa.evaluate({ identity: DEMO_CASES[0]!.identity, tool: 'x__y', args: {} });
    expect(d.version).toMatch(/^demo-\d{4}-\d{2}-\d{2}\.\d+$/);
  });
});

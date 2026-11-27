// `make demo` asserts its own expectations (exit 1 on any surprise): run it as the end-to-end check.
import { execFileSync } from 'node:child_process';
import { expect, it } from 'vitest';

it('the five scripted demo scenarios behave as documented', () => {
  const out = execFileSync('node', ['packages/demo-agent/src/demo.ts'], { encoding: 'utf8' });
  expect(out).toContain('✔ all 5 scenarios behaved as expected');
  expect(out).not.toContain('✘');
}, 150_000); // may wait up to a minute for a quota window used by earlier tests to reset

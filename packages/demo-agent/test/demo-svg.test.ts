import { expect, it } from 'vitest';
import { renderSvg } from '../src/demo-svg.ts';

it('renders one escaped, animated line per output line, without audit timestamps', () => {
  const svg = renderSvg(
    '1. a <b> & c\n   #2    2026-11-27T12:44:54.512Z  tool_call   x  allow\n   ✔ ok\n',
  );
  expect(svg.match(/<text /g)).toHaveLength(4); // plus the "$ make demo" prompt
  expect(svg).toContain('1. a &lt;b&gt; &amp; c');
  expect(svg).not.toContain('2026-11-27T');
  expect(svg).toContain('#2    tool_call');
  expect(svg).toContain('@keyframes l3{');
});

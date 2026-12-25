// Renders `make demo` output as an animated terminal SVG for the README: make -s demo | node demo-svg.ts > docs/demo.svg
import { readFileSync } from 'node:fs';

const CHAR_W = 7.8; // advance of a 13px monospace glyph
const LINE_H = 18;
const PAD = 16;
const TOP = 40; // room for the window bar
const STEP = 0.12; // seconds between lines
const PAUSE = 0.7; // extra seconds at each blank line (between scenarios)
const HOLD = 6; // seconds the full output stays before the loop restarts

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function color(line: string): string {
  if (line.startsWith('$')) return '#e6edf3';
  if (/^\d\. /.test(line)) return '#e6edf3" font-weight="bold';
  if (line.includes('✔')) return '#3fb950';
  if (line.includes('✘') || /result: Denied/.test(line)) return '#f85149';
  if (/^\s+#\d+/.test(line)) return '#8b949e';
  return '#c9d1d9';
}

export function renderSvg(output: string): string {
  // Audit timestamps make the rows too wide to read in a README; the rest is the output as printed.
  const lines = [
    '$ make demo',
    ...output
      .trimEnd()
      .split('\n')
      .map((l) => l.replace(/ {2}\d{4}-\d\d-\d\dT\S+Z /, ' ')),
  ];
  const at: number[] = [];
  let t = 0.5;
  for (const line of lines) {
    at.push(t);
    t += STEP + (line.trim() === '' ? PAUSE : 0);
  }
  const total = t + HOLD;
  const width = Math.ceil(Math.max(...lines.map((l) => l.length)) * CHAR_W + 2 * PAD);
  const height = TOP + lines.length * LINE_H + PAD;
  const pct = (s: number) => ((s / total) * 100).toFixed(2);
  const keyframes = at.map(
    (s, i) => `@keyframes l${i}{0%,${pct(s)}%{opacity:0}${pct(s + 0.01)}%,100%{opacity:1}}`,
  );
  const text = lines.map(
    (l, i) =>
      `<text x="${PAD}" y="${TOP + (i + 1) * LINE_H - 4}" fill="${color(l)}" style="animation:l${i} ${total.toFixed(2)}s infinite">${esc(l)}</text>`,
  );
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Output of make demo: the five procura scenarios">
<style>text{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre;opacity:0}${keyframes.join('')}</style>
<rect width="100%" height="100%" rx="8" fill="#0d1117"/>
<circle cx="20" cy="18" r="6" fill="#ff5f56"/><circle cx="40" cy="18" r="6" fill="#ffbd2e"/><circle cx="60" cy="18" r="6" fill="#27c93f"/>
${text.join('\n')}
</svg>
`;
}

if (process.argv[1] === import.meta.filename)
  process.stdout.write(renderSvg(readFileSync(0, 'utf8')));

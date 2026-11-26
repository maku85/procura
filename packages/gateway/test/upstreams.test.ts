import { describe, expect, it } from 'vitest';
import { ConfigSchema } from '../src/config.ts';
import { splitToolName } from '../src/upstreams.ts';

describe('splitToolName', () => {
  it('splits on the first separator only', () => {
    expect(splitToolName('notes__read_note')).toEqual({ upstream: 'notes', tool: 'read_note' });
    expect(splitToolName('notes__a__b')).toEqual({ upstream: 'notes', tool: 'a__b' });
  });
  it.each(['read_note', '__read_note', 'notes__', ''])('rejects %j', (name) => {
    expect(splitToolName(name)).toBeUndefined();
  });
});

describe('config', () => {
  const upstream = { name: 'notes', url: 'http://notes:3000/mcp' };
  it('applies defaults', () => {
    expect(ConfigSchema.parse({ upstreams: [upstream] })).toMatchObject({ port: 3000, host: '127.0.0.1' });
  });
  it.each(['my_notes', 'a__b', 'Notes', '-x', ''])('rejects upstream name %j', (name) => {
    expect(() => ConfigSchema.parse({ upstreams: [{ ...upstream, name }] })).toThrow();
  });
  it('rejects duplicate upstream names and empty upstream lists', () => {
    expect(() => ConfigSchema.parse({ upstreams: [upstream, upstream] })).toThrow();
    expect(() => ConfigSchema.parse({ upstreams: [] })).toThrow();
  });
});

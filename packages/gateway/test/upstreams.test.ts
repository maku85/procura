// biome-ignore-all lint/suspicious/noTemplateCurlyInString: these tests feed literal ${VAR} placeholders to expandEnv
import { describe, expect, it } from 'vitest';
import { ConfigSchema, expandEnv } from '../src/config.ts';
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
  const base = {
    publicUrl: 'http://localhost:3000',
    policy: { engine: 'yaml', file: '/tmp/policy.yaml' },
    auth: {
      issuer: 'http://idp/realms/x',
      audience: 'procura-gateway',
      jwksUrl: 'http://idp/jwks',
    },
  };
  it('applies defaults', () => {
    expect(ConfigSchema.parse({ ...base, upstreams: [upstream] })).toMatchObject({
      port: 3000,
      host: '127.0.0.1',
    });
  });
  it.each(['my_notes', 'a__b', 'Notes', '-x', ''])('rejects upstream name %j', (name) => {
    expect(() => ConfigSchema.parse({ ...base, upstreams: [{ ...upstream, name }] })).toThrow();
  });
  it('requires inbound auth settings', () => {
    expect(() =>
      ConfigSchema.parse({ publicUrl: base.publicUrl, upstreams: [upstream] }),
    ).toThrow();
  });
  it('rejects duplicate upstream names and empty upstream lists', () => {
    expect(() => ConfigSchema.parse({ ...base, upstreams: [upstream, upstream] })).toThrow();
    expect(() => ConfigSchema.parse({ ...base, upstreams: [] })).toThrow();
  });
});

describe('expandEnv', () => {
  it('replaces ${NAME} placeholders from the environment', () => {
    expect(expandEnv('issuer: ${ISSUER}/x', { ISSUER: 'https://idp' })).toBe(
      'issuer: https://idp/x',
    );
  });
  it('fails on an unset variable instead of leaving it empty', () => {
    expect(() => expandEnv('issuer: ${MISSING}', {})).toThrow('${MISSING}');
  });
  it('ignores lowercase and other dollar syntax', () => {
    expect(expandEnv('a: ${lower} $HOME ${1X}', {})).toBe('a: ${lower} $HOME ${1X}');
  });
});

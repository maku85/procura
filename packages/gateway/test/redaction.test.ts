import { describe, expect, it } from 'vitest';
import { RedactionSchema, Redactor } from '../src/redaction.ts';

const r = new Redactor();
const redact = (s: string) => r.redact(s).redacted;

// Fake but well-formed test values. The IBANs are the published documentation examples.
const JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVlLWhlcmU';
const PEM = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----';

describe('built-in detectors', () => {
  it.each([
    ['aws_access_key', 'key AKIAIOSFODNN7EXAMPLE end', 'key [REDACTED:aws_access_key] end'],
    ['aws_access_key (temporary)', 'ASIAIOSFODNN7EXAMPLE', '[REDACTED:aws_access_key]'],
    ['private_key', `x ${PEM} y`, 'x [REDACTED:private_key] y'],
    [
      'private_key without END (truncated)',
      'x -----BEGIN PRIVATE KEY-----\nMIIE...',
      'x [REDACTED:private_key]',
    ],
    ['jwt', `token ${JWT}`, 'token [REDACTED:jwt]'],
    [
      'bearer_token',
      'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123',
      'Authorization: [REDACTED:bearer_token]',
    ],
    ['api_key (OpenAI style)', 'sk-proj-abcdefghijklmnopqrstuvwx', '[REDACTED:api_key]'],
    ['api_key (GitHub)', `ghp_${'a'.repeat(36)}`, '[REDACTED:api_key]'],
    ['api_key (Slack)', 'xoxb-1234567890-abcdef', '[REDACTED:api_key]'],
    ['email', 'mail ada.rossi@example.com now', 'mail [REDACTED:email] now'],
    ['iban (compact)', 'GB82WEST12345698765432', '[REDACTED:iban]'],
    ['iban (grouped)', 'DE89 3704 0044 0532 0130 00', '[REDACTED:iban]'],
    ['iban (alphanumeric BBAN)', 'FR1420041010050500013M02606', '[REDACTED:iban]'],
    ['phone (international)', 'call +1 202-555-0143', 'call [REDACTED:phone]'],
    ['phone (Italian)', '+39 06 1234 5678', '[REDACTED:phone]'],
  ])('%s', (_label, input, expected) => {
    expect(redact(input)).toBe(expected);
  });

  it('a JWT inside a Bearer header is fully redacted', () => {
    expect(redact(`Bearer ${JWT}`)).not.toContain('eyJ');
  });

  it.each([
    ['IBAN with a bad checksum', 'GB00WEST12345698765432'],
    ['too short to be a phone number', '+1 555'],
    ['local phone format (ambiguous)', '06 1234 5678'],
    ['an ISO timestamp with offset', '2026-11-27T10:00:00+01:00'],
    ['a UUID', '742ce821-9bf2-42cc-84e6-23467dad66ec'],
    ['a sha256 hash', 'a'.repeat(64)],
    ['AKIA too short', 'AKIA1234'],
    ['plain prose', 'Ada Rossi called about note n1'],
  ])('does not flag %s', (_label, input) => {
    expect(redact(input)).toBe(input);
  });
});

describe('Redactor', () => {
  it('walks nested objects and arrays without mutating the original', () => {
    const value = {
      a: ['x ada@example.com', { b: 'AKIAIOSFODNN7EXAMPLE', n: 1, t: true, z: null }],
    };
    const { redacted, found } = r.redact(value);
    expect(redacted).toEqual({
      a: ['x [REDACTED:email]', { b: '[REDACTED:aws_access_key]', n: 1, t: true, z: null }],
    });
    expect(found.sort()).toEqual(['aws_access_key', 'email']);
    expect(value.a[0]).toBe('x ada@example.com');
  });

  it('scans object keys, and keeps every entry when redacted keys collide', () => {
    expect(r.inspectInput({ m: { AKIAIOSFODNN7EXAMPLE: 1 } })).toEqual({
      blocked: ['aws_access_key'],
      redacted: { m: { '[REDACTED:aws_access_key]': 1 } },
    });
    expect(r.inspectOutput({ 'ada@example.com': 1, 'bob@example.com': 2, id: 3 })).toEqual({
      blocked: [],
      redacted: { '[REDACTED:email]': 1, '[REDACTED:email]#2': 2, id: 3 },
    });
  });

  it('redacts Error messages and stacks but leaves class instances alone', () => {
    const err = r.redact(new Error('failed for ada@example.com')).redacted;
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toBe('failed for [REDACTED:email]');
    expect(err.stack).not.toContain('ada@example.com');
    const url = new URL('http://x/?mail=ada@example.com');
    expect(r.redact(url).redacted).toBe(url);
  });

  it('inspectInput: by default blocks secrets, allows PII, and always returns a redacted copy', () => {
    expect(r.inspectInput({ q: 'ada@example.com' })).toEqual({
      blocked: [],
      redacted: { q: '[REDACTED:email]' },
    });
    expect(r.inspectInput({ q: `${JWT} AKIAIOSFODNN7EXAMPLE` }).blocked.sort()).toEqual([
      'aws_access_key',
      'jwt',
    ]);
  });

  it('inspectOutput honours per-detector actions: redact, block, allow', () => {
    const custom = new Redactor(
      RedactionSchema.parse({
        detectors: { email: { output: 'allow' }, private_key: { output: 'block' } },
        custom: [{ name: 'ticket', pattern: 'TICKET-\\d{6}', input: 'block' }],
      }),
    );
    expect(custom.inspectOutput({ t: 'ada@example.com TICKET-123456' })).toEqual({
      blocked: [],
      redacted: { t: 'ada@example.com [REDACTED:ticket]' },
    });
    expect(custom.inspectOutput({ t: PEM }).blocked).toEqual(['private_key']);
    expect(custom.inspectInput({ t: 'TICKET-123456' }).blocked).toEqual(['ticket']);
    // Logs and audit copies ignore `allow`: everything is redacted there.
    expect(custom.redact('ada@example.com').redacted).toBe('[REDACTED:email]');
  });

  it.each([
    ['redact as an input action', { detectors: { email: { input: 'redact' } } }],
    ['an unknown detector', { detectors: { ssn: { output: 'redact' } } }],
    ['an invalid custom regex', { custom: [{ name: 'x', pattern: '([' }] }],
    ['a bad custom name', { custom: [{ name: 'Bad Name', pattern: 'x' }] }],
    ['an unknown key', { detectors: {}, extra: true }],
  ])('config rejects %s', (_label, config) => {
    expect(() => RedactionSchema.parse(config)).toThrow();
  });
});

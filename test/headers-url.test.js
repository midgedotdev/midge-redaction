import { it, expect } from 'vitest';
import { redactHeaders, redactUrl } from '../src/index.js';

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';

it('headers array form', () => {
  expect(redactHeaders([
    { name: 'Authorization', value: 'Bearer x' },
    { name: 'Content-Type', value: 'application/json' },
    { name: 'X-Idempotency-Key', value: 'k' },
    { name: 'Cookie', value: 'a=b' },
    { name: ':authority', value: 'api.example.com' },
    { name: 'X-Trace', value: JWT },
  ])).toEqual([
    { name: 'Authorization', value: '[REDACTED]' },
    { name: 'Content-Type', value: 'application/json' },
    { name: 'X-Idempotency-Key', value: '[REDACTED]' },
    { name: 'Cookie', value: '[REDACTED]' },
    { name: ':authority', value: 'api.example.com' },
    { name: 'X-Trace', value: '[REDACTED]' },
  ]);
});

it('headers record form + extra names', () => {
  expect(redactHeaders({ authorization: 'x', 'x-tenant': 't', accept: '*/*' }, { extraHeaderNames: ['X-Tenant'] }))
    .toEqual({ authorization: '[REDACTED]', 'x-tenant': '[REDACTED]', accept: '*/*' });
});

it.each([
  ['https://api.x.com/cb?code=abc&state=xyz&page=2', 'https://api.x.com/cb?code=[REDACTED]&state=xyz&page=2'],
  [`https://x.com/p?next=${JWT}&q=hello`, 'https://x.com/p?next=[REDACTED]&q=hello'],
  ['https://user:pass@x.com/a', 'https://user:[REDACTED]@x.com/a'],
  ['/relative/path?token=t', '/relative/path?token=[REDACTED]'],
  ['https://x.com/a#access_token=t&x=1', 'https://x.com/a#access_token=[REDACTED]&x=1'],
  ['https://x.com/a?q=a%20b', 'https://x.com/a?q=a%20b'],
  ['not a url', 'not a url'],
])('redactUrl(%s)', (input, expected) => expect(redactUrl(input)).toBe(expected));

it('field-name rules also apply to URL params, including workspace extras', () => {
  expect(redactUrl('https://x.com/r?reset_token=abc&newPassword=p&page=1')).toBe('https://x.com/r?reset_token=[REDACTED]&newPassword=[REDACTED]&page=1');
  expect(redactUrl('https://x.com/r?customerRef=c1', { extraFieldNames: ['customer_ref'] })).toBe('https://x.com/r?customerRef=[REDACTED]');
});

it('a query segment with no `=` is a value: it passes the value rules, and plain ones keep their spelling', () => {
  expect(redactUrl(`https://x.com/cb?${JWT}`)).toBe('https://x.com/cb?[REDACTED]');
  expect(redactUrl(`https://x.com/cb?page=2&${JWT}&flag`)).toBe('https://x.com/cb?page=2&[REDACTED]&flag');
  expect(redactUrl('https://x.com/u?jane.doe%40example.com')).not.toContain('jane.doe');
  expect(redactUrl('https://x.com/a?debug&q=a%20b')).toBe('https://x.com/a?debug&q=a%20b');
});

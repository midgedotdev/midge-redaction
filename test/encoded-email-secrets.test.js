import { it, expect } from 'vitest';
import { maskEmail, redactBody, redactText, redactSecretValues } from '../src/index.js';

// A Next.js server action echoed the page's query string with the address percent-encoded (recording HhVyKwHQILos).
it('masks a percent-encoded email in text and bodies', () => {
  expect(maskEmail('latee%40gmail.com')).toBe('l***%40gmail.com');
  expect(redactText('?a=1&email=latee%40gmail.com&b=2')).toBe('?a=1&email=l***%40gmail.com&b=2');
  const body = '0:{"q":"?firstName=A&email=latee%40gmail.com&actor=x","i":false}';
  expect(redactBody(body, 'text/x-component')).not.toContain('latee');
  expect(redactText('john@gmail.com')).toBe('j***@gmail.com');
});

it('replaces known secret values, also URL-encoded and JSON-escaped', () => {
  const secrets = ['Password321$', 'a"b\\c d+e'];
  expect(redactSecretValues('["Password321$"]', secrets)).toBe('["[REDACTED]"]');
  expect(redactSecretValues('p=Password321%24&x=1', secrets)).toBe('p=[REDACTED]&x=1');
  expect(redactSecretValues('{"v":"a\\"b\\\\c d+e"}', secrets)).toBe('{"v":"[REDACTED]"}');
  expect(redactSecretValues('q=a%22b%5Cc+d%2Be', secrets)).toBe('q=[REDACTED]');
  expect(redactSecretValues('nothing here', secrets)).toBe('nothing here');
});

it('ignores values too short to be a password', () => {
  expect(redactSecretValues('abc 12 true', ['abc', '12', ''])).toBe('abc 12 true');
});

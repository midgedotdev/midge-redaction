import { it, expect } from 'vitest';
import { redactBody } from '../src/index.js';

// 2026-11-25 audit: Yahoo Mail's contact lookup (recording TCJQYWyGd5id) keys its result by address,
// {"contacts_by_ep":{"smtp:someone@example.org":[…]}}. The value rules only saw values, so the keys kept the addresses.
it('masks emails and secrets in JSON object keys', () => {
  const body = JSON.stringify({ contacts_by_ep: { 'smtp:jane.doe@example.org': ['d938.0c4a'], 'smtp:john%40example.org': [] } });
  const out = redactBody(body, 'application/json');
  expect(out).not.toContain('jane.doe');
  expect(out).not.toContain('john');
  expect(JSON.parse(out).contacts_by_ep).toEqual({ 'smtp:j***@example.org': ['d938.0c4a'], 'smtp:j***%40example.org': [] });
  // The same inside JSON kept as a string (a batch response wraps each result this way).
  const nested = redactBody(JSON.stringify({ result: body }), 'application/json');
  expect(nested).not.toContain('jane.doe');
});

it('leaves ordinary keys alone', () => {
  const body = JSON.stringify({ '@type': 'Person', '@context': 'https://schema.org', userId: 42, 'a.b-c_d': 1 });
  expect(redactBody(body, 'application/json')).toBe(body);
});

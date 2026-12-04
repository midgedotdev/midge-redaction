import { it, expect } from 'vitest';
import { redactText, createReport } from '../src/index.js';

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';

it.each([
  [`token=${JWT} ok`, 'token=[REDACTED] ok'],
  ['card 4111 1111 1111 1111 end', 'card [REDACTED] end'],
  ['card 4111-1111-1111-1111', 'card [REDACTED]'],
  ['order 4111111111111112', 'order 4111111111111112'], // fails Luhn
  ['Authorization: Bearer abc.def-123', 'Authorization: Bearer [REDACTED]'],
  ['key sk_live_51Habc123XYZ', 'key [REDACTED]'],
  ['aws AKIAIOSFODNN7EXAMPLE', 'aws [REDACTED]'],
  ['gh ghp_abcdefghijklmnopqrstuvwxyz0123456789', 'gh [REDACTED]'],
  ['pat github_pat_11ABCDEFG0123456789_abcdefghijklmnop', 'pat [REDACTED]'],
  ['slack xoxb-1234-5678-abcdef', 'slack [REDACTED]'],
  ['g AIzaSyA-1234567890abcdefghijklmnopqrstu', 'g [REDACTED]'],
  ['llm sk-ant-api03-abcDEF_123', 'llm [REDACTED]'],
  ['llm sk-proj-abcDEF123456', 'llm [REDACTED]'],
  ['-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----', '[REDACTED]'],
  ['mail john@gmail.com', 'mail j***@gmail.com'],
  ['call +90 532 123 4567 now', 'call +90 5** *** **67 now'],
  ['id 550e8400-e29b-41d4-a716-446655440000', 'id 550e8400-e29b-41d4-a716-446655440000'],
  ['ts 1731234567890', 'ts 1731234567890'],
  ['n 12345678901234567890123', 'n 12345678901234567890123'], // no card match inside a 23-digit run
])('redactText(%j)', (input, expected) => {
  expect(redactText(input)).toBe(expected);
});

it('counts rules in report', () => {
  const report = createReport();
  redactText(`a ${JWT} b john@gmail.com c 4111111111111111`, { report });
  expect(report.toJSON()).toEqual({ jwt: 1, email: 1, card: 1 });
});

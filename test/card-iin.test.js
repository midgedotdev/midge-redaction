import { describe, expect, it } from 'vitest';
import { REDACTED, isLikelyCardNumber, redactBody, redactText } from '../src/index.js';

// Every number below passes the Luhn check; only the issuer digit (ISO/IEC 7812 MII) differs.
describe('card numbers need a card issuer prefix', () => {
  it.each([
    ['millisecond timestamp', '1731234567898'],
    ['snowflake id', '1284321048976543215'],
    ['internal id starting with 9', '9000123456789016'],
    ['internal id starting with 7', '7000123456789010'],
  ])('keeps a %s', (_label, n) => {
    expect(isLikelyCardNumber(n)).toBe(false);
    expect(redactText(`id=${n}&page=2 created ${n}`)).toBe(`id=${n}&page=2 created ${n}`);
  });

  it.each([
    ['Visa 13', '4222222222222'],
    ['Mir', '2200700000000009'],
    ['UnionPay', '6200000000000005'],
    ['JCB', '3530111333300000'],
    ['Maestro', '6759649826438453'],
    ['UATP (15 digits, starts with 1)', '135412345678911'],
  ])('still redacts %s', (_label, n) => {
    expect(isLikelyCardNumber(n)).toBe(true);
    expect(redactText(`card ${n}`)).toBe(`card ${REDACTED}`);
  });

  it('keeps a timestamp stored as a JSON number', () => {
    const body = '{"createdAt":1731234567898,"n":4111111111111111}';
    expect(JSON.parse(redactBody(body, 'application/json'))).toEqual({ createdAt: 1731234567898, n: REDACTED });
  });
});

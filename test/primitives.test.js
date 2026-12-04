import { describe, it, expect } from 'vitest';
import { REDACTED, isLuhnValid, maskEmail, maskPhone } from '../src/index.js';

describe('primitives', () => {
  it('REDACTED placeholder', () => expect(REDACTED).toBe('[REDACTED]'));
  it('luhn', () => {
    expect(isLuhnValid('4111111111111111')).toBe(true);
    expect(isLuhnValid('4111 1111 1111 1111')).toBe(true);
    expect(isLuhnValid('378282246310005')).toBe(true);
    expect(isLuhnValid('4111111111111112')).toBe(false);
    expect(isLuhnValid('1731234567890')).toBe(false);
  });
  it('maskEmail keeps first char and domain', () => {
    expect(maskEmail('john@gmail.com')).toBe('j***@gmail.com');
    expect(maskEmail('a@b.co')).toBe('a***@b.co');
  });
  it('maskPhone keeps country code, first national digit, last two digits and separators', () => {
    expect(maskPhone('+90 532 123 4567')).toBe('+90 5** *** **67');
    expect(maskPhone('+90 532 123 45 67')).toBe('+90 5** *** ** 67');
    expect(maskPhone('+1 (415) 555-0132')).toBe('+1 (4**) ***-**32');
    expect(maskPhone('+905321234567')).toBe('+905*******67'); // no separators: '+' + first 3 digits + last 2
  });
});

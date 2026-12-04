import { it, expect } from 'vitest';
import { redactJson, redactBody, isSensitiveField } from '../src/index.js';

it('field matching', () => {
  expect(isSensitiveField('newPassword')).toBe(true);
  expect(isSensitiveField('card_number')).toBe(true);
  expect(isSensitiveField('company')).toBe(false);
  expect(isSensitiveField('spinner')).toBe(false);
  expect(isSensitiveField('ping')).toBe(false);
  expect(isSensitiveField('customerRef', ['customer_ref'])).toBe(true);
});

it('redactJson recursive + subtree + value patterns', () => {
  expect(redactJson({
    user: 'a', password: { hash: 'h' }, pin: '1234', ping: 'pong',
    nested: { accessToken: 'y', card_number: '4111111111111111', list: [{ cvv: '123' }] },
    msg: 'Bearer abc', email: 'john@gmail.com',
  })).toEqual({
    user: 'a', password: '[REDACTED]', pin: '[REDACTED]', ping: 'pong',
    nested: { accessToken: '[REDACTED]', card_number: '[REDACTED]', list: [{ cvv: '[REDACTED]' }] },
    msg: 'Bearer [REDACTED]', email: 'j***@gmail.com',
  });
});

it('redactBody json keeps formatting-agnostic valid JSON', () => {
  const out = redactBody('{"email":"john@gmail.com","password":"p"}', 'application/json; charset=utf-8');
  expect(JSON.parse(out)).toEqual({ email: 'j***@gmail.com', password: '[REDACTED]' });
});

it('redactBody form-urlencoded writes literal placeholder', () => {
  expect(redactBody('user=a&password=p&token=t', 'application/x-www-form-urlencoded'))
    .toBe('user=a&password=[REDACTED]&token=[REDACTED]');
});

it('redactBody multipart', () => {
  const body = '--XyZ\r\nContent-Disposition: form-data; name="password"\r\n\r\nsecret\r\n--XyZ\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n--XyZ--';
  const out = redactBody(body, 'multipart/form-data; boundary=XyZ');
  expect(out).toContain('name="password"\r\n\r\n[REDACTED]\r\n');
  expect(out).toContain('name="title"\r\n\r\nhello\r\n');
});

it('invalid json falls back to text patterns', () => {
  expect(redactBody('{bad 4111111111111111', 'application/json')).toBe('{bad [REDACTED]');
});

it('null body passthrough', () => {
  expect(redactBody(null, 'application/json')).toBe(null);
});

it('passwords and one-time codes under other names', () => {
  const names = ['passcode', 'newPwd', 'oldPwd', 'user_pass', 'passphrase', 'otp_code', 'mfaCode', 'totp',
    'verification_code', 'security_code', 'pin_code', 'seed_phrase', 'code_verifier', 'mnemonic'];
  const out = redactJson(Object.fromEntries(names.map((n) => [n, 'SECRET'])));
  for (const n of names) expect(out[n], n).toBe('[REDACTED]');
  const benign = ['shipping', 'footprint', 'passenger', 'compass', 'speed', 'topic', 'pinned', 'bypass', 'opinion'];
  expect(redactJson(Object.fromEntries(benign.map((n) => [n, 'v'])))).toEqual(Object.fromEntries(benign.map((n) => [n, 'v'])));
});

it('form and multipart fields follow the URL rules (code, code_verifier, sig, user[password])', () => {
  expect(redactBody('code=c0de&code_verifier=v3r&sig=s1g&user%5Bpassword%5D=pw&page=2', 'application/x-www-form-urlencoded'))
    .toBe('code=[REDACTED]&code_verifier=[REDACTED]&sig=[REDACTED]&user%5Bpassword%5D=[REDACTED]&page=2');
  const b = 'XyZ';
  const part = (name, value) => `--${b}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`;
  const out = redactBody(`${part('code', 'c0de')}${part('sig', 's1g')}${part('page', '2')}--${b}--\r\n`, `multipart/form-data; boundary=${b}`);
  expect(out).not.toContain('c0de');
  expect(out).not.toContain('s1g');
  expect(out).toContain('\r\n\r\n2\r\n');
});

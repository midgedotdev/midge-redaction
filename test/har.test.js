import { it, expect } from 'vitest';
import fs from 'node:fs';
import { redactHar, createRedactor } from '../src/index.js';

const har = JSON.parse(fs.readFileSync(new URL('./fixtures/secrets.har', import.meta.url), 'utf8'));
const SECRETS = ['SECRET_BEARER_1','SECRET_COOKIE_1','SECRET_SETCOOKIE_1','SECRET_QS_1','SECRET_PARAM_1','SECRET_BODY_1','SECRET_B64_1','SECRET_WS_1','SECRET_PATH_1','SECRET_REF_1','SECRET_LOC_1','SECRET_INIT_1','SECRET_INIT_2'];

it('no secret survives anywhere in the HAR (decoded base64 included)', () => {
  const { har: out } = redactHar(har);
  const decoded = out.log.entries.map(e => e.response.content.encoding === 'base64'
    ? Buffer.from(e.response.content.text, 'base64').toString('utf8') : '').join('\n');
  const all = JSON.stringify(out) + decoded;
  for (const s of SECRETS) expect(all).not.toContain(s);
  expect(all).toContain('[REDACTED]');
});

it('binary base64 bodies are untouched and input is not mutated', () => {
  const before = JSON.stringify(har);
  const { har: out } = redactHar(har);
  const png = out.log.entries.find(e => e.response.content.mimeType === 'image/png');
  const orig = har.log.entries.find(e => e.response.content.mimeType === 'image/png');
  expect(png.response.content.text).toBe(orig.response.content.text);
  expect(JSON.stringify(har)).toBe(before);
});

it('report counts', () => {
  const { report } = redactHar(har);
  expect(report.header).toBeGreaterThanOrEqual(1);
  expect(report.cookie).toBeGreaterThanOrEqual(2);
  expect(report.urlParam).toBeGreaterThanOrEqual(1);
  expect(report.bodyField).toBeGreaterThanOrEqual(3);
});

it('rejects non-HAR', () => {
  expect(() => redactHar({ foo: 1 })).toThrow('Not a HAR file: missing log.entries');
});

it('createRedactor applies extras and shares one report', () => {
  const r = createRedactor({ extraFieldNames: ['customerRef'] });
  expect(r.json({ customerRef: 'c1', ok: 1 })).toEqual({ customerRef: '[REDACTED]', ok: 1 });
  r.text('john@gmail.com');
  expect(r.report()).toEqual({ bodyField: 1, email: 1 });
});

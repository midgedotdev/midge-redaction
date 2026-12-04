import { it, expect } from 'vitest';
import { redactText, redactBody, redactJson, redactHeaders, redactHar } from '../src/index.js';

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';

it('C1: URL params inside free text and URL-carrying headers', () => {
  const h = redactHeaders([
    { name: ':path', value: '/x?token=SECRET1' },
    { name: 'Referer', value: 'https://a.com/reset?token=SECRET2&code=SECRET3' },
    { name: 'Location', value: 'https://app.com/cb?code=SECRET4#access_token=SECRET5' },
    { name: 'Content-Location', value: '/x?api_key=SECRET6' },
    { name: 'Link', value: '<https://a.com/p?session=SECRET7>; rel="next"' },
  ]);
  const all = JSON.stringify(h);
  for (let i = 1; i <= 7; i++) expect(all).not.toContain(`SECRET${i}`);
  expect(redactText('GET https://u:pw1234@h.com/a failed')).toBe('GET https://u:[REDACTED]@h.com/a failed');
});

it('C1: HAR _initiator and unknown fields are swept', () => {
  const har = { log: { entries: [{
    request: { method: 'GET', url: 'https://a.com/', headers: { referer: 'https://a.com/r?token=SECRET8' } },
    response: { status: 200, headers: [], content: {} },
    _initiator: { type: 'script', url: 'https://a.com/cb?code=SECRET9', stack: { callFrames: [{ url: 'https://a.com/x?access_token=SECRET10' }] } },
  }] } };
  const out = JSON.stringify(redactHar(har).har);
  for (const s of ['SECRET8', 'SECRET9', 'SECRET10']) expect(out).not.toContain(s);
});

it('I1: common secret field names', () => {
  expect(redactJson({ password_confirmation: 'a', passwordConfirm: 'b', secretKey: 'c', aws_secret_access_key: 'd', tokens: { access: 'e' }, session_id: 'f', sessionId: 'g', authorization: 'h', cookie: 'i', credentials: { x: 'j' } }))
    .toEqual({ password_confirmation: '[REDACTED]', passwordConfirm: '[REDACTED]', secretKey: '[REDACTED]', aws_secret_access_key: '[REDACTED]', tokens: '[REDACTED]', session_id: '[REDACTED]', sessionId: '[REDACTED]', authorization: '[REDACTED]', cookie: '[REDACTED]', credentials: '[REDACTED]' });
  expect(redactBody('user%5Bpassword_confirmation%5D=hunter2&x=1', 'application/x-www-form-urlencoded')).not.toContain('hunter2');
  expect(redactText('/a?session_id=S1&sid=S2&PHPSESSID=S3&auth_key=S4&page=2')).toBe('/a?session_id=[REDACTED]&sid=[REDACTED]&PHPSESSID=[REDACTED]&auth_key=[REDACTED]&page=2');
});

it('I2: JSON inside strings, framed messages, text bodies, URLs in body strings', () => {
  expect(redactBody('{"data":"{\\"password\\":\\"hunter2\\"}"}', 'application/json')).not.toContain('hunter2');
  expect(redactBody('42["login",{"password":"hunter3"}]', null)).not.toContain('hunter3');
  expect(redactBody('{"token":"hunter4"}\u001e', null)).not.toContain('hunter4');
  expect(redactBody('{"a":1}\n{"token":"hunter5"}\n', 'application/x-ndjson')).not.toContain('hunter5');
  expect(redactBody(")]}'\n{\"token\":\"hunter6\"}", 'application/json')).not.toContain('hunter6');
  expect(redactBody('data: {"token":"hunter7"}\n\n', 'text/event-stream')).not.toContain('hunter7');
  expect(redactBody('user=a&password=hunter8', 'text/plain')).not.toContain('hunter8');
  const s3 = redactJson({ url: 'https://b.s3.amazonaws.com/f?X-Amz-Signature=SIG123&X-Amz-Security-Token=TOK456' });
  expect(JSON.stringify(s3)).not.toMatch(/SIG123|TOK456/);
  expect(redactJson({ payment: { number: 4111111111111111 } })).toEqual({ payment: { number: '[REDACTED]' } });
});

it('m2: unchanged JSON keeps its exact text (no big-int corruption, no reformat)', () => {
  const body = '{ "id": 12345678901234567890, "name": "x" }';
  expect(redactBody(body, 'application/json')).toBe(body);
});

it('m4/m15: base64 text with unlisted MIME and multipart blob parts', () => {
  const b64 = Buffer.from('{"token":"hunter9"}').toString('base64');
  const har = { log: { entries: [{ request: { method: 'POST', url: 'https://a.com/', headers: [], postData: { mimeType: 'multipart/form-data; boundary=B', text: '--B\r\nContent-Disposition: form-data; name="meta"; filename="blob"\r\nContent-Type: application/json\r\n\r\n{"password":"hunter10"}\r\n--B--' } }, response: { status: 200, headers: [], content: { mimeType: 'application/x-amz-json-1.1', encoding: 'base64', text: b64 } } }] } };
  const { har: out } = redactHar(har);
  expect(Buffer.from(out.log.entries[0].response.content.text, 'base64').toString()).not.toContain('hunter9');
  expect(out.log.entries[0].request.postData.text).not.toContain('hunter10');
});

it('I3: linear time on large inputs (no ReDoS)', () => {
  for (const big of ['a'.repeat(300_000), 'a1._%+-'.repeat(50_000), '"' + 'k'.repeat(300_000)]) {
    const t = performance.now();
    redactText(big);
    expect(performance.now() - t).toBeLessThan(400);
  }
});

it('keeps idempotence: redacting twice changes nothing more', () => {
  const once = redactText(`a ${JWT} b token=x john@acme.com /r?code=y`);
  expect(redactText(once)).toBe(once);
});

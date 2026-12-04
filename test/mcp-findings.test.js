import { describe, expect, it } from 'vitest';
import { REDACTED, redactJson, redactText } from '../src/index.js';

// Found by a coding agent reading a Postman recording through Midge's MCP server (2026-11-12): a Basic credential,
// x.com headers and the end of a URL-encoded Bearer token were still in the stored logs.

const BASIC = 'Basic dlFvTDM3bXpVOmh1bnRlcjI=';

describe('headers written as key/value objects', () => {
  it('redacts the value next to a sensitive key or name', () => {
    const body = {
      headers: [
        { key: 'Authorization', value: BASIC },
        { key: 'x-csrf-token', value: 'a1b2c3d4e5f6a1b2c3d4' },
        { name: 'Cookie', value: 'sid=abc123def456' },
        { key: 'Content-Type', value: 'application/json' },
      ],
    };
    const out = /** @type {any} */ (redactJson(body));
    expect(out.headers[0]).toEqual({ key: 'Authorization', value: REDACTED });
    expect(out.headers[1]).toEqual({ key: 'x-csrf-token', value: REDACTED });
    expect(out.headers[2]).toEqual({ name: 'Cookie', value: REDACTED });
    expect(out.headers[3]).toEqual({ key: 'Content-Type', value: 'application/json' });
  });

  it('works inside JSON kept as a string (Postman history bodies)', () => {
    const body = JSON.stringify({ request: { header: [{ key: 'authorization', value: BASIC, type: 'text' }] } });
    const out = /** @type {string} */ (redactJson(body));
    expect(out).not.toContain('dlFvTDM3');
    expect(JSON.parse(out).request.header[0]).toEqual({ key: 'authorization', value: REDACTED, type: 'text' });
  });

  it('redacts [name, value] pairs', () => {
    const out = /** @type {any} */ (redactJson({ h: [['Authorization', BASIC], ['Accept', '*/*']] }));
    expect(out.h).toEqual([['Authorization', REDACTED], ['Accept', '*/*']]);
  });

  it('when the JSON was cut and only text is left', () => {
    const text = `{"key":"Authorization","value":"${BASIC}","type":"text"},{"key":"Accept","value":"*/*"`;
    const out = redactText(text);
    expect(out).not.toContain('dlFvTDM3');
    expect(out).toContain('"Accept","value":"*/*"');
  });
});

describe('credentials in text', () => {
  it('Basic credentials', () => {
    expect(redactText(`Authorization: ${BASIC}`)).not.toContain('dlFvTDM3');
    expect(redactText(`curl -H "Authorization: ${BASIC}" https://x.dev`)).not.toContain('dlFvTDM3');
    expect(redactText(`basic auth header was ${BASIC}`)).toBe(`basic auth header was Basic ${REDACTED}`);
  });

  it('a URL-encoded Bearer token, to the end', () => {
    const out = redactText('auth=Bearer%20abcDEF123%3D1Zv7ttfkQ9%2Bxyz&next=1');
    expect(out).not.toContain('1Zv7ttfk');
    expect(out).toContain('next=1');
    expect(redactText('Bearer abc.def%3D1Zv7ttfkQ9')).toBe(`Bearer ${REDACTED}`);
  });

  it('the tail an older rule left after the placeholder', () => {
    expect(redactText('Bearer [REDACTED]%3D1Zv7ttfkQ9 ok')).toBe(`Bearer ${REDACTED} ok`);
    expect(redactText('token=[REDACTED]&next=1')).toBe(`token=${REDACTED}&next=1`);
  });

  it('CORS headers that only say true stay', () => {
    const out = /** @type {any} */ (redactJson({ h: [['access-control-allow-credentials', 'true']] }));
    expect(out.h).toEqual([['access-control-allow-credentials', 'true']]);
  });

  it('header lines with secret-looking names', () => {
    for (const line of ['x-csrf-token: a1b2c3d4e5f6', 'X-Api-Key: k_9f8e7d6c5b4a', 'Cookie: sid=abc; theme=dark', 'Proxy-Authorization: Digest x=1']) {
      const out = redactText(line);
      expect(out.endsWith(REDACTED), line).toBe(true);
    }
    expect(redactText('Content-Type: application/json')).toBe('Content-Type: application/json');
  });

  it('leaves the word "basic" alone in prose', () => {
    expect(redactText('a basic example of the feature')).toBe('a basic example of the feature');
  });
});

import { it, expect } from 'vitest';
import { redactBody, redactText } from '../src/index.js';

// Findings of the 2026-11-23 audit of every stored recording.
const HEADER = 'eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCJ9';
const PAYLOAD = 'eyJzdWIiOiIxMjMiLCJlbWFpbCI6ImFAYi5jb20ifQ';

// oidc-client's "User loaded {…}" console line, cut at the capture's text limit inside the access token
// (recording nnbLyaoXohX9 and 29 others): no closing quote, and the JWT lost its signature.
it('hides a sensitive JSON value that runs to the end of a cut text', () => {
  const cut = `User loaded {"id_token":"[REDACTED]","session_state":"[REDACTED]","access_token":"${HEADER}.${PAYLOAD.slice(0, 30)}`;
  const out = redactText(cut);
  expect(out).not.toContain(PAYLOAD.slice(0, 20));
  expect(out).toContain('"access_token":"[REDACTED]');
  expect(redactText('{"password":"hunter2-and-mo')).toBe('{"password":"[REDACTED]');
  expect(redactText('{"note":"a long harmless val')).toBe('{"note":"a long harmless val');
  // The same inside a JSON body cut at the body limit.
  expect(redactBody('{"user":{"refresh_token":"abc123def456ghi', 'application/json')).not.toContain('abc123');
});

it('hides a JWT whose signature was cut off', () => {
  expect(redactText(`x ${HEADER}.${PAYLOAD}`)).toBe('x [REDACTED]');
  expect(redactText(`x ${HEADER}.${PAYLOAD}.`)).toBe('x [REDACTED]');
});

// Links inside a Gmail sync response (recording 3PW8FedrLVUl): the token follows an encoded '='.
it('hides a JWT right after a percent-encoded or JSON-escaped equals sign', () => {
  const jwt = `${HEADER}.${PAYLOAD}.c2lnbmF0dXJl`;
  expect(redactText(`/tracking/1?m%3D${jwt}%26j%3D1`)).toBe('/tracking/1?m%3D[REDACTED]%26j%3D1');
  expect(redactText(`feedback?token\\u003d${jwt}\\u0026amp;entry_id`)).toBe('feedback?token\\u003d[REDACTED]\\u0026amp;entry_id');
});

// A lead's phone number typed with extra digits (recording fNsKctZjDstU): 16 digits, one more than E.164 allows.
it('masks a + number a little longer than E.164', () => {
  expect(redactText('"phoneNumber":"+2348012345678901"')).not.toContain('8012345678');
});

import { describe, expect, it } from 'vitest';
import { REDACTED, isSensitiveField, redactText } from '../src/index.js';

// Seen in real recordings (scan of 2026-12-03): values that are not secrets but were redacted.
describe('decimal fractions are not card numbers', () => {
  it.each([
    ['a longitude in escaped JSON', '\\"longitude\\":-80.30186467674382,\\"ownerMailing\\"'],
    ['a map bbox in a URL', 'bbox=-75.07934411917499%2C41.53216445238776%2C-75.05534411917499'],
    ['an SVG dash array', 'stroke-dasharray=\\"50.26548245743669 50.26548245743669\\"'],
    ['a float in a log line', 'acres 0.21585145536700356 ok'],
  ])('keeps %s', (_label, text) => {
    expect(redactText(text)).toBe(text);
  });

  it('still redacts a card number after a sentence ends', () => {
    expect(redactText('Paid.4111111111111111')).toBe(`Paid.${REDACTED}`);
    expect(redactText('card 4111111111111111.')).toBe(`card ${REDACTED}.`);
  });
});

describe('HTML attributes named key are not secrets', () => {
  it.each([
    'wire:key="chip-119-open"',
    'x-bind:key="row-3"',
    '<li :key="item-4">',
    // an HTML response kept inside a JSON string, as the capture stores it
    'class=\\"fi-modal\\" wire:key=\\"ldsteapSMDrG5cAPOcA9.actions.modal\\" x-on',
    '<li wire:key=\\"chip-119-open\\">',
  ])('keeps %s', (html) => {
    expect(redactText(html)).toBe(html);
  });

  it('still redacts a key query parameter', () => {
    expect(redactText('/maps?key=AIzaSyA-abcdefghijklmnop')).toBe(`/maps?key=${REDACTED}`);
  });
});

describe('settings that only mention a sensitive word', () => {
  it.each([
    'session_replay_sample_rate', 'sessionSampleRate', 'sessionTimeout', 'session_count', 'max_tokens',
    'prompt_tokens', 'tokenLifespan', 'passwordMinLength', 'otp_enabled', 'token_expires_in',
  ])('%s is not sensitive', (key) => {
    expect(isSensitiveField(key)).toBe(false);
  });

  it.each(['session_id', 'sessionToken', 'access_token', 'password', 'refreshToken', 'otp'])(
    '%s stays sensitive',
    (key) => {
      expect(isSensitiveField(key)).toBe(true);
    },
  );

  it('keeps a sample rate in a console line', () => {
    const line = '{"session_sample_rate":100,"session_replay_sample_rate":20}';
    expect(redactText(line)).toBe(line);
  });

  it('a workspace-defined name still wins', () => {
    expect(isSensitiveField('session_count', ['session_count'])).toBe(true);
  });
});

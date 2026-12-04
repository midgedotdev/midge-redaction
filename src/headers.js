import { REDACTED } from './primitives.js';
import { redactText } from './text.js';
import { isSensitiveHeader } from './rules.js';

/** @typedef {import('./body.js').RedactOptions} RedactOptions */

/** @param {string} name @param {string} value @param {RedactOptions} opts */
function redactHeaderValue(name, value, opts) {
  if (isSensitiveHeader(name, opts.extraHeaderNames)) {
    const lower = name.toLowerCase();
    opts.report?.count(lower === 'cookie' || lower === 'set-cookie' ? 'cookie' : 'header');
    return REDACTED;
  }
  return typeof value === 'string' ? redactText(value, opts) : value;
}

/**
 * Redacts headers given either as HAR-style `[{name, value}]` or as a `{name: value}` record.
 * The input shape is preserved; the input is not mutated.
 * @template {Array<{name: string, value: string}> | Record<string, string>} T
 * @param {T} headers
 * @param {RedactOptions} [opts]
 * @returns {T}
 */
export function redactHeaders(headers, opts = {}) {
  if (Array.isArray(headers)) {
    return /** @type {T} */ (headers.map((h) => ({ ...h, value: redactHeaderValue(h.name, h.value, opts) })));
  }
  if (headers && typeof headers === 'object') {
    return /** @type {T} */ (
      Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, redactHeaderValue(k, v, opts)]))
    );
  }
  return headers;
}

import { REDACTED } from './primitives.js';
import { redactText } from './text.js';
import { SENSITIVE_URL_PARAMS, isSensitiveField } from './rules.js';

/** @typedef {import('./body.js').RedactOptions} RedactOptions */

function safeDecode(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

/** Redacts `a=b&c=d` pairs, rewriting only the pairs whose value changes. */
function redactParams(params, opts) {
  return params
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      if (eq < 0) {
        // `?eyJhbGciOi…` or `?jane@example.com`: a segment with no `=` is all value, so it passes the value rules.
        const value = safeDecode(pair);
        const redacted = redactText(value, opts);
        return redacted === value ? pair : encodeURIComponent(redacted).replaceAll(encodeURIComponent(REDACTED), REDACTED);
      }
      const rawKey = pair.slice(0, eq);
      const key = safeDecode(rawKey);
      if (SENSITIVE_URL_PARAMS.has(key.toLowerCase()) || isSensitiveField(key, opts.extraFieldNames)) {
        opts.report?.count('urlParam');
        return `${rawKey}=${REDACTED}`;
      }
      const rawValue = pair.slice(eq + 1);
      const value = safeDecode(rawValue);
      const redacted = redactText(value, opts);
      if (redacted === value) return pair;
      return `${rawKey}=${encodeURIComponent(redacted).replaceAll(encodeURIComponent(REDACTED), REDACTED)}`;
    })
    .join('&');
}

/**
 * Redacts sensitive query/fragment parameters, the password in userinfo and value patterns
 * anywhere in the URL. Works on absolute and relative URLs; untouched parts keep their
 * original spelling.
 * @param {string} url
 * @param {RedactOptions} [opts]
 * @returns {string}
 */
export function redactUrl(url, opts = {}) {
  if (typeof url !== 'string' || url === '') return url;
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)?([^?#]*)(\?[^#]*)?(#.*)?$/.exec(url);
  if (!m) return redactText(url, opts);
  const [, scheme = '', rest = '', query = '', fragment = ''] = m;

  let authority = '';
  let path = rest;
  if (scheme) {
    const slash = rest.indexOf('/');
    authority = slash < 0 ? rest : rest.slice(0, slash);
    path = slash < 0 ? '' : rest.slice(slash);
  }

  const at = authority.lastIndexOf('@');
  if (at >= 0) {
    const userinfo = authority.slice(0, at);
    const host = authority.slice(at + 1);
    const colon = userinfo.indexOf(':');
    let user = colon >= 0 ? userinfo.slice(0, colon) : userinfo;
    user = redactText(user, opts);
    if (colon >= 0) {
      opts.report?.count('urlUserinfo');
      authority = `${user}:${REDACTED}@${host}`;
    } else {
      authority = `${user}@${host}`;
    }
  }

  const newPath = redactText(path, opts);
  const newQuery = query ? `?${redactParams(query.slice(1), opts)}` : '';
  let newFragment = fragment;
  if (fragment) {
    const body = fragment.slice(1);
    newFragment = `#${body.includes('=') ? redactParams(body, opts) : redactText(body, opts)}`;
  }
  return `${scheme}${authority}${newPath}${newQuery}${newFragment}`;
}

import { REDACTED, isLikelyCardNumber, maskFieldPhone } from './primitives.js';
import { isSensitiveKey, redactText } from './text.js';
import { isPhoneField, isSensitiveField, isSensitiveHeader } from './rules.js';

/**
 * @typedef {object} RedactOptions
 * @property {import('./report.js').Report} [report]
 * @property {string[]} [extraFieldNames]
 * @property {string[]} [extraHeaderNames]
 */

/**
 * Recursively redacts a parsed JSON value. A sensitive key loses its whole subtree;
 * every other string goes through the value patterns.
 * @param {unknown} value
 * @param {RedactOptions} [opts]
 * @returns {unknown}
 */
export function redactJson(value, opts = {}) {
  if (typeof value === 'string') {
    const t = value.trimStart();
    if (t.startsWith('{') || t.startsWith('[')) {
      try {
        return JSON.stringify(redactJson(JSON.parse(value), opts)); // JSON stored as a string
      } catch {
        /* not JSON after all */
      }
    }
    return redactText(value, opts);
  }
  if (typeof value === 'number') {
    if (Number.isInteger(value) && isLikelyCardNumber(String(Math.abs(value)))) {
      opts.report?.count('card');
      return REDACTED;
    }
    return value;
  }
  if (Array.isArray(value)) {
    // ["Authorization", "Basic …"]: a header as a pair.
    if (value.length === 2 && typeof value[0] === 'string' && typeof value[1] === 'string' && sensitiveLabel(value[0], opts)) {
      opts.report?.count('header');
      return [value[0], REDACTED];
    }
    return value.map((v) => redactJson(v, opts));
  }
  if (value && typeof value === 'object') {
    // {"key": "Authorization", "value": "Basic …"}: a header as an object (Postman, HAR, many APIs). The keys are
    // "key" and "value", so the name to check is in the other field.
    const record = /** @type {Record<string, unknown>} */ (value);
    const label = ['key', 'name', 'header', 'field'].map((k) => record[k]).find((v) => typeof v === 'string');
    const pairIsSecret = 'value' in record && typeof label === 'string' && sensitiveLabel(label, opts);
    /** @type {Record<string, unknown>} */
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      let next;
      let masked;
      if (pairIsSecret && k === 'value' && v !== null && v !== undefined) {
        opts.report?.count('header');
        next = REDACTED;
      } else if (v !== null && v !== undefined && isSensitiveField(k, opts.extraFieldNames)) {
        opts.report?.count('bodyField');
        next = REDACTED;
      } else if ((masked = phoneValue(k, v)) !== null) {
        opts.report?.count('phone');
        next = masked;
      } else {
        next = redactJson(v, opts);
      }
      // Some APIs key their data by address ({"smtp:jane@example.org": […]}), so the key goes through the value
      // patterns too. Shorter keys can't hold an email or a secret.
      const key = k.length >= 6 ? redactText(k, opts) : k;
      // defineProperty keeps keys such as "__proto__" as plain own properties.
      Object.defineProperty(out, key, { value: next, enumerable: true, writable: true, configurable: true });
    }
    return out;
  }
  return value;
}

/** A phone field's number masked (a string, also for a number value), or null. @param {string} key @param {unknown} v */
function phoneValue(key, v) {
  const text = typeof v === 'string' ? v : Number.isInteger(v) ? String(v) : null;
  return text !== null && isPhoneField(key) ? maskFieldPhone(text) : null;
}

/** A header or field name whose value is a secret. @param {string} name @param {RedactOptions} opts */
function sensitiveLabel(name, opts) {
  // CORS headers only name other headers or say true/false ("access-control-allow-credentials: true").
  return /^[A-Za-z0-9_.:-]{1,128}$/.test(name) && !/^access-control-/i.test(name)
    && (isSensitiveHeader(name, opts.extraHeaderNames) || isSensitiveField(name, opts.extraFieldNames));
}

/** Encodes a form value but keeps the placeholder readable. */
function encodeFormValue(v) {
  return encodeURIComponent(v).replaceAll(encodeURIComponent(REDACTED), REDACTED);
}

function decodeFormPart(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

/** @param {string} body @param {RedactOptions} opts */
function redactForm(body, opts) {
  return body
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      if (eq < 0) return pair;
      const rawKey = pair.slice(0, eq);
      const rawValue = pair.slice(eq + 1);
      if (isSensitiveKey(rawKey, opts.extraFieldNames)) { // as in a URL: code=, sig=, user[password]=
        opts.report?.count('bodyField');
        return `${rawKey}=${REDACTED}`;
      }
      const value = decodeFormPart(rawValue);
      const redacted = redactText(value, opts);
      return redacted === value ? pair : `${rawKey}=${encodeFormValue(redacted)}`;
    })
    .join('&');
}

/** @param {string} body @param {string} boundary @param {RedactOptions} opts */
function redactMultipart(body, boundary, opts) {
  const delimiter = `--${boundary}`;
  const parts = body.split(delimiter);
  return parts
    .map((part, i) => {
      if (i === 0 || part.startsWith('--')) return part; // preamble / closing delimiter
      const sep = part.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n';
      const headerEnd = part.indexOf(sep);
      if (headerEnd < 0) return part;
      const headers = part.slice(0, headerEnd);
      const rest = part.slice(headerEnd + sep.length);
      const eol = rest.endsWith('\r\n') ? '\r\n' : rest.endsWith('\n') ? '\n' : '';
      const content = rest.slice(0, rest.length - eol.length);
      const name = /(?<![a-z])name="?([^";\r\n]*)"?/i.exec(headers)?.[1] ?? '';
      let next;
      if (/filename=/i.test(headers)) {
        // File part: redact only when it is text (e.g. a JSON Blob); leave binary bytes alone.
        // eslint-disable-next-line no-control-regex
        if (/[\u0000-\u0008\u000e-\u001f]/.test(content)) return part;
        const partType = /content-type:\s*([^\r\n;]+)/i.exec(headers)?.[1] ?? null;
        next = redactBody(content, partType, opts);
      } else if (isSensitiveKey(name, opts.extraFieldNames)) {
        opts.report?.count('bodyField');
        next = REDACTED;
      } else {
        next = redactText(content, opts);
      }
      return `${headers}${sep}${next}${eol}`;
    })
    .join(delimiter);
}

/**
 * Redacts a request/response body according to its content type.
 * JSON (or anything that parses as a JSON object/array), urlencoded forms and multipart
 * forms are handled structurally; everything else gets the value patterns.
 * @param {string | null | undefined} body
 * @param {string | null} contentType
 * @param {RedactOptions} [opts]
 * @returns {string | null | undefined}
 */
export function redactBody(body, contentType, opts = {}) {
  if (body === null || body === undefined || body === '') return body;
  const ct = (contentType ?? '').toLowerCase();
  const trimmed = body.trimStart();
  const looksJson = trimmed.startsWith('{') || trimmed.startsWith('[');

  if (ct.includes('application/json') || ct.includes('+json') || looksJson) {
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      // Framed or prefixed JSON (socket.io, SignalR, NDJSON, SSE, XSSI): text rules cover it.
      return redactText(body, opts);
    }
    const redacted = redactJson(parsed, opts);
    // Unchanged: keep the original text (formatting and big integers stay exact).
    return JSON.stringify(redacted) === JSON.stringify(parsed) ? body : JSON.stringify(redacted);
  }
  if (ct.includes('application/x-www-form-urlencoded')) return redactForm(body, opts);
  if (ct.includes('multipart/form-data')) {
    const boundary = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType ?? '');
    const b = boundary?.[1] ?? boundary?.[2];
    if (b) return redactMultipart(body, b, opts);
  }
  return redactText(body, opts);
}

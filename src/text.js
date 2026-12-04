import { REDACTED, isLikelyCardNumber, maskEmail, maskFieldPhone, maskPhone } from './primitives.js';
import { SENSITIVE_URL_PARAMS, isPhoneField, isSensitiveField, isSensitiveHeader } from './rules.js';

/** @typedef {import('./report.js').Report} Report */
/** @typedef {import('./report.js').RuleId} RuleId */

// Every pattern is anchored by a lookbehind or a literal prefix and uses bounded quantifiers,
// so matching stays linear on large inputs (no ReDoS).
const PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
// Also right after an encoded '=' (m%3DeyJ…, token\u003deyJ… in a link inside a body), and header.payload alone: a
// token cut at the capture's length limit loses its signature (the payload is JSON too, so it starts with eyJ).
const JWT = /(?:(?<=%3[Dd]|\\u003[Dd])|(?<![A-Za-z0-9_]))eyJ[A-Za-z0-9_-]{2,}\.(?:eyJ[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*)?|[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*)/g;
// % too: a URL-encoded token (Bearer%20abc%3D…) must go to its end, not stop at the first escape.
const BEARER = /\b(Bearer)(\s+|%20)[A-Za-z0-9\-._~+/%]+=*/g;
const TAIL = /(?<=\b(?:Bearer|Basic)(?:\s+|%20))\[REDACTED\](?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+/=-])[A-Za-z0-9%._~+/=-]*/g;
// HTTP Basic: base64 of user:password. Checked in code so prose ("Basic example") stays.
const BASIC = /\b(Basic)(\s+|%20)([A-Za-z0-9+/]{6,4096}={0,2})(?![A-Za-z0-9+/=])/g;
// A header line in a log, a curl command or a raw request: "Authorization: …", "x-csrf-token: …", "Cookie: …".
const HEADER_LINE = /(?<![A-Za-z0-9-])((?:proxy-)?authorization|set-cookie|cookie|x-[A-Za-z0-9-]{0,40}(?:token|key|secret|auth|session)[A-Za-z0-9-]{0,40})(\s{0,5}:\s{0,5})([^\r\n"'\\]{1,4096})/gi;
// {"key": "Authorization", "value": "…"}: headers kept as objects (Postman, HAR) in text that isn't whole JSON.
const PAIR = /"(key|name)"(\s{0,10}:\s{0,10})"([^"\\\n]{1,128})"(\s{0,10},\s{0,10})"value"(\s{0,10}:\s{0,10})"((?:[^"\\\n]|\\.){0,20000})"/g;
const API_KEYS = [
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/g, // Stripe secret / restricted
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g, // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g, // GitHub fine-grained PAT
  /\bxox[abposr]-[A-Za-z0-9-]{8,}/g, // Slack
  /\bAIza[0-9A-Za-z_-]{30,}/g, // Google API key
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{8,}/g, // LLM provider keys
];
// scheme://user:password@host
const USERINFO = /\b([a-z][a-z0-9+.-]{0,20}:\/\/)([^\s/?#@:]{1,256}):([^\s/?#@]{1,256})@/gi;
// key=value in query strings, fragments, form bodies, cookies and log lines.
const KEY_VALUE = /(?<![A-Za-z0-9_.\-[\]%])([A-Za-z0-9_.\-[\]%]{1,128})=([^&#;\s"'<>,)]{1,4096})/g;
// "key": "value" / "key": 123 in JSON that is embedded in text (or failed to parse as a whole).
const JSON_KEY_VALUE = /"([A-Za-z0-9_.-]{1,128})"(\s{0,10}:\s{0,10})("(?:[^"\\\n]|\\.){0,20000}"|-?\d{1,40}(?:\.\d{1,20})?)/g;
// "key": "value… at the very end: text cut at the capture's limit inside the value, so there is no closing quote.
const JSON_KEY_VALUE_CUT = /"([A-Za-z0-9_.-]{1,128})"(\s{0,10}:\s{0,10})"((?:[^"\\\n]|\\.){1,20000})$/;
// \"key\": \"value\" — JSON escaped inside another JSON string.
const ESCAPED_JSON_KEY_VALUE = /\\"([A-Za-z0-9_.-]{1,128})\\"(\s{0,10}:\s{0,10})\\"((?:[^"\\]|\\[^"]){0,20000})\\"/g;
// 13–19 digits, optionally grouped by single spaces or dashes, not inside a longer word/number. Not the fraction of
// a decimal either (a longitude, an SVG dash length): "-80.3018646767438" was redacted when its digits passed Luhn.
const CARD = /(?<![\w-])(?<!\d\.)(?:\d[ -]?){12,18}\d(?![\w-])/g;
// @ or %40: a query string copied into a body or a log keeps the address percent-encoded.
const EMAIL = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}/g;
const PHONE = /\+\d[\d ().-]{6,30}\d/g;
// A file as base64 (a PDF or a spreadsheet in a JSON body, an image as a data: URL): 1000+ characters in one run.
// The rules can't see inside it and nobody reads it in a log, so it becomes its size. URL-safe base64 (- and _) is
// one run too: a tracking link's payload goes whole, not from its middle.
const BASE64_FILE = /(?:data:[\w.+-]{1,100}\/[\w.+-]{1,100};base64,)?(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{1000,}={0,2}/g;

function decodeKey(raw) {
  let k = raw;
  try {
    k = decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    /* keep raw */
  }
  const bracket = /\[([^\]]*)\]$/.exec(k); // user[password] → password
  return bracket ? bracket[1] : k;
}

/** True for query/form/JSON keys that must lose their value. */
export function isSensitiveKey(rawKey, extra = []) {
  const key = decodeKey(rawKey);
  return SENSITIVE_URL_PARAMS.has(key.toLowerCase()) || isSensitiveField(key, extra);
}

/**
 * Applies value patterns (spec §5.4, §5.5) and key-based rules for key=value pairs and
 * embedded JSON to free text.
 * @param {string} text
 * @param {{ report?: Report, extraFieldNames?: string[] }} [opts]
 * @returns {string}
 */
export function redactText(text, opts = {}) {
  if (typeof text !== 'string' || text.length === 0) return text;
  const { report, extraFieldNames = [], extraHeaderNames = [] } = opts;
  /** @param {RuleId} rule */
  const hit = (rule) => report?.count(rule);

  let out = text.replace(PRIVATE_KEY, () => (hit('privateKey'), REDACTED));
  out = out.replace(BASE64_FILE, (m) => {
    const run = m.slice(m.indexOf(',') + 1); // without the data: prefix
    // Base64 mixes cases and digits; a hex digest or a long word doesn't.
    if (!/[0-9]/.test(run) || !/[a-z]/.test(run) || !/[A-Z]/.test(run)) return m;
    return `[base64 file, ${Math.max(1, Math.round((run.length * 3) / 4 / 1024))} KB]`;
  });
  out = out.replace(JWT, () => (hit('jwt'), REDACTED));
  out = out.replace(BEARER, (_m, word, gap) => (hit('bearer'), `${word}${gap === '%20' ? ' ' : gap}${REDACTED}`));
  // What an older rule left after the placeholder: "Bearer [REDACTED]%3D1Zv7…" (the token went on past an escape).
  out = out.replace(TAIL, () => (hit('bearer'), REDACTED));
  out = out.replace(BASIC, (m, word, gap, token) => {
    // base64 of user:password has digits, symbols or mixed case; a word after "Basic" in a sentence doesn't.
    if (token.length < 8 || !(/[0-9+/=]/.test(token) || (/[A-Z]/.test(token.slice(1)) && /[a-z]/.test(token)))) return m;
    hit('bearer');
    return `${word}${gap === '%20' ? ' ' : gap}${REDACTED}`;
  });
  out = out.replace(HEADER_LINE, (m, name, sep, value) => {
    // "Bearer [REDACTED]" is already done; the scheme word stays readable ("Digest x=1" → "Digest [REDACTED]").
    if (/^([A-Za-z0-9-]{1,30}\s+)?\[REDACTED\]\s*$/.test(value)) return m;
    hit('header');
    const scheme = /^(Basic|Bearer|Digest|Token|Negotiate|NTLM|Hawk|ApiKey|AWS4-HMAC-SHA256)\s/i.exec(value);
    return `${name}${sep}${scheme ? `${scheme[1]} ` : ''}${REDACTED}`;
  });
  out = out.replace(PAIR, (m, label, s1, name, comma, s2) => {
    if (!isSensitiveHeader(name, extraHeaderNames) && !isSensitiveField(name, extraFieldNames)) return m;
    hit('header');
    return `"${label}"${s1}"${name}"${comma}"value"${s2}"${REDACTED}"`;
  });
  for (const re of API_KEYS) out = out.replace(re, () => (hit('apiKey'), REDACTED));
  out = out.replace(USERINFO, (_m, scheme, user) => (hit('urlUserinfo'), `${scheme}${user}:${REDACTED}@`));
  out = out.replace(KEY_VALUE, (m, key, value, offset, all) => {
    if (value === REDACTED || !isSensitiveKey(key, extraFieldNames)) return m;
    // An HTML attribute, not a parameter: Livewire's wire:key, Alpine's x-bind:key, Vue's :key hold element ids.
    if (key.toLowerCase() === 'key' && all[offset - 1] === ':') return m;
    hit('urlParam');
    return `${key}=${REDACTED}`;
  });
  out = out.replace(JSON_KEY_VALUE, (m, key, sep, value) => {
    if (isPhoneField(key)) {
      const masked = maskFieldPhone(value.startsWith('"') ? value.slice(1, -1) : value);
      if (masked !== null) return (hit('phone'), `"${key}"${sep}"${masked}"`);
    }
    if (value === `"${REDACTED}"` || !isSensitiveField(key, extraFieldNames)) return m;
    hit('bodyField');
    return `"${key}"${sep}"${REDACTED}"`;
  });
  out = out.replace(JSON_KEY_VALUE_CUT, (m, key, sep, value) => {
    if (value === REDACTED || !isSensitiveField(key, extraFieldNames)) return m;
    hit('bodyField');
    return `"${key}"${sep}"${REDACTED}`;
  });
  out = out.replace(ESCAPED_JSON_KEY_VALUE, (m, key, sep, value) => {
    const masked = isPhoneField(key) ? maskFieldPhone(value) : null;
    if (masked !== null) return (hit('phone'), `\\"${key}\\"${sep}\\"${masked}\\"`);
    if (value === REDACTED || !isSensitiveField(key, extraFieldNames)) return m;
    hit('bodyField');
    return `\\"${key}\\"${sep}\\"${REDACTED}\\"`;
  });
  out = out.replace(CARD, (m) => {
    if (!isLikelyCardNumber(m)) return m;
    hit('card');
    return REDACTED;
  });
  out = out.replace(EMAIL, (m) => (hit('email'), maskEmail(m)));
  out = out.replace(PHONE, (m) => {
    const digits = m.replace(/\D/g, '').length;
    if (digits < 8 || digits > 17) return m; // E.164 stops at 15; typed numbers carry an extra 0 or two
    hit('phone');
    return maskPhone(m);
  });
  return out;
}

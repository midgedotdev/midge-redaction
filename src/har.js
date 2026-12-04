import { REDACTED } from './primitives.js';
import { createReport } from './report.js';
import { isSensitiveKey, redactText } from './text.js';
import { redactBody } from './body.js';
import { redactHeaders } from './headers.js';
import { redactUrl } from './url.js';
import { SENSITIVE_URL_PARAMS, isSensitiveField } from './rules.js';

/** @typedef {import('./body.js').RedactOptions} RedactOptions */

// Content that is binary by type; everything else is decoded and redacted if it is valid UTF-8.
const BINARY_MIME = /^(image|audio|video|font)\/|^application\/(octet-stream|pdf|zip|gzip|x-gzip|wasm|x-protobuf|protobuf|grpc|vnd\.ms-fontobject)\b/i;

/** Returns the UTF-8 text of a base64 body, or null when it is not valid UTF-8 (binary). */
function base64ToUtf8(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function utf8ToBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

/** @param {Array<{name: string, value: string}>|undefined} cookies @param {RedactOptions} o */
function redactCookies(cookies, o) {
  if (!Array.isArray(cookies)) return;
  for (const c of cookies) {
    if (c && c.value) {
      c.value = REDACTED;
      o.report?.count('cookie');
    }
  }
}

/** @param {{content?: any}} res @param {RedactOptions} o */
function redactContent(content, o) {
  if (!content || typeof content.text !== 'string' || content.text === '') return;
  const mime = content.mimeType ?? '';
  if (content.encoding === 'base64') {
    if (BINARY_MIME.test(mime)) return; // binary: leave the bytes alone
    let decoded;
    try {
      decoded = base64ToUtf8(content.text);
    } catch {
      return;
    }
    if (decoded === null) return;
    const redacted = redactBody(decoded, mime, o);
    if (redacted !== decoded) content.text = utf8ToBase64(redacted);
    return;
  }
  content.text = redactBody(content.text, mime, o);
}

/** Applies redactText to every string in `node` (in place) except where `skip` says so. */
function sweep(node, o, skip) {
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      if (typeof node[i] === 'string') node[i] = redactText(node[i], o);
      else if (node[i] && typeof node[i] === 'object') sweep(node[i], o, skip);
    }
    return;
  }
  for (const key of Object.keys(node)) {
    if (skip(node, key)) continue;
    const v = node[key];
    if (typeof v === 'string') node[key] = redactText(v, o);
    else if (v && typeof v === 'object') sweep(v, o, skip);
  }
}

/**
 * Redacts a HAR 1.2 document. Returns a deep copy; the input is not mutated.
 * @param {any} har
 * @param {RedactOptions} [opts]
 * @returns {{ har: any, report: Record<string, number> }}
 */
export function redactHar(har, opts = {}) {
  if (!har || !har.log || !Array.isArray(har.log.entries)) {
    throw new Error('Not a HAR file: missing log.entries');
  }
  const report = opts.report ?? createReport();
  /** @type {RedactOptions} */
  const o = { ...opts, report };
  const out = structuredClone(har);

  for (const page of out.log.pages ?? []) {
    if (typeof page?.title === 'string') {
      page.title = /^[a-z][a-z0-9+.-]*:\/\//i.test(page.title) ? redactUrl(page.title, o) : redactText(page.title, o);
    }
  }

  for (const e of out.log.entries) {
    const req = e.request ?? {};
    if (typeof req.url === 'string') req.url = redactUrl(req.url, o);
    if (req.headers && typeof req.headers === 'object') req.headers = redactHeaders(req.headers, o);
    redactCookies(req.cookies, o);
    for (const q of req.queryString ?? []) {
      if (!q || typeof q.value !== 'string') continue;
      if (SENSITIVE_URL_PARAMS.has(String(q.name).toLowerCase()) || isSensitiveField(q.name, o.extraFieldNames)) {
        q.value = REDACTED;
        report.count('urlParam');
      } else {
        q.value = redactText(q.value, o);
      }
    }
    if (req.postData) {
      if (typeof req.postData.text === 'string') {
        req.postData.text = redactBody(req.postData.text, req.postData.mimeType ?? null, o);
      }
      for (const p of req.postData.params ?? []) {
        if (!p || typeof p.value !== 'string') continue;
        if (isSensitiveKey(String(p.name), o.extraFieldNames)) {
          p.value = REDACTED;
          report.count('bodyField');
        } else {
          p.value = redactText(p.value, o);
        }
      }
    }

    const res = e.response ?? {};
    if (res.headers && typeof res.headers === 'object') res.headers = redactHeaders(res.headers, o);
    redactCookies(res.cookies, o);
    redactContent(res.content, o);
    if (typeof res.redirectURL === 'string' && res.redirectURL) res.redirectURL = redactUrl(res.redirectURL, o);

    for (const msg of e._webSocketMessages ?? []) {
      if (msg && typeof msg.data === 'string') msg.data = redactBody(msg.data, null, o);
    }

    // Final sweep: every remaining string (pseudo-headers, _initiator stacks, vendor fields)
    // goes through the text rules, so unknown places fail safe. Base64 bodies are skipped.
    sweep(e, o, (obj, key) => key === 'text' && obj === res.content && res.content?.encoding === 'base64');
  }
  return { har: out, report: report.toJSON() };
}

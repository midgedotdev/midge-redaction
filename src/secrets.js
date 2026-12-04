import { REDACTED } from './primitives.js';

const MIN_LENGTH = 4;

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The forms a value takes on the wire: as typed, URL-encoded, form-encoded and escaped inside a JSON string. */
function wireForms(value) {
  const forms = new Set([value]);
  try {
    const uri = encodeURIComponent(value);
    forms.add(uri);
    forms.add(uri.replace(/%20/g, '+'));
  } catch {
    /* lone surrogate */
  }
  forms.add(JSON.stringify(value).slice(1, -1));
  return [...forms].sort((a, b) => b.length - a.length);
}

/**
 * Replaces values known to be secret (what was typed into a password field) wherever they appear. Bodies without
 * key names, such as a Next.js server action's `["hunter22"]`, give the key rules nothing to go on.
 * @param {string} text
 * @param {Iterable<string>} values
 * @returns {string}
 */
export function redactSecretValues(text, values) {
  if (typeof text !== 'string' || !text) return text;
  const forms = [];
  for (const v of values ?? []) if (typeof v === 'string' && v.length >= MIN_LENGTH) forms.push(...wireForms(v));
  if (!forms.length) return text;
  const re = new RegExp([...new Set(forms)].sort((a, b) => b.length - a.length).map(escapeRegExp).join('|'), 'g');
  return text.replace(re, REDACTED);
}

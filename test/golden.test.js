import { it, expect } from 'vitest';
import rawSecrets from './golden/secrets.json' with { type: 'json' };
import benign from './golden/benign.json' with { type: 'json' };
import { redactText, redactUrl, redactHeaders, redactBody } from '../src/index.js';

// Some fake tokens are split by <> in the JSON so that secret scanners (GitHub push protection) don't stop the
// public repository; the tests see them whole.
const join = (v) => (typeof v === 'string' ? v.replaceAll('<>', '') : v);
const secrets = rawSecrets.map((c) => Object.fromEntries(Object.entries(c).map(([k, v]) => [k, join(v)])));

const run = (c) => c.where === 'text' ? redactText(c.input)
  : c.where === 'url' ? redactUrl(c.input)
  : c.where === 'header' ? redactHeaders([{ name: c.headerName, value: c.input }])[0].value
  : redactBody(c.input, c.contentType ?? 'application/json');

it.each(secrets)('leaks nothing: $where $secret', (c) => expect(run(c)).not.toContain(c.secret));
it.each(benign)('keeps benign: $where $input', (c) => expect(run(c)).toBe(c.input));

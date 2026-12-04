import { createReport } from './report.js';
import { redactText } from './text.js';
import { redactJson, redactBody } from './body.js';
import { redactHeaders } from './headers.js';
import { redactUrl } from './url.js';
import { redactHar } from './har.js';

/**
 * Binds workspace options and one shared report to every redaction function.
 * @param {{ extraFieldNames?: string[], extraHeaderNames?: string[] }} [opts]
 */
export function createRedactor(opts = {}) {
  const report = createReport();
  const o = { ...opts, report };
  return {
    text: (/** @type {string} */ t) => redactText(t, o),
    json: (/** @type {unknown} */ v) => redactJson(v, o),
    body: (/** @type {string|null|undefined} */ b, /** @type {string|null} */ ct) => redactBody(b, ct, o),
    headers: (h) => redactHeaders(h, o),
    url: (/** @type {string} */ u) => redactUrl(u, o),
    har: (h) => redactHar(h, o).har,
    report: () => report.toJSON(),
  };
}

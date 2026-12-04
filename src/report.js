/**
 * @typedef {'header'|'cookie'|'urlParam'|'urlUserinfo'|'bodyField'|'jwt'|'card'|'apiKey'|'bearer'|'privateKey'|'email'|'phone'|'custom'} RuleId
 */

/**
 * @typedef {object} Report
 * @property {(rule: RuleId, n?: number) => void} count
 * @property {() => Partial<Record<RuleId, number>>} toJSON  Only rules with a count above zero.
 */

/** @returns {Report} */
export function createReport() {
  /** @type {Partial<Record<RuleId, number>>} */
  const counts = {};
  return {
    count(rule, n = 1) {
      if (n > 0) counts[rule] = (counts[rule] ?? 0) + n;
    },
    toJSON() {
      return { ...counts };
    },
  };
}

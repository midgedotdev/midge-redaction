/** Lower-cases and strips every non-alphanumeric character: `card_number` → `cardnumber`. */
export function normalizeKey(name) {
  return String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
}

export const SENSITIVE_FIELD_EXACT = new Set([
  'pass', 'pwd', 'otp', 'pin', 'cvv', 'cvc', 'card', 'pan', 'iban', 'ssn', 'sid', 'auth', 'authkey',
]);

/**
 * Strong stems: a normalized name that CONTAINS one of these is sensitive
 * (password_confirmation, secretKey, tokens, session_id, aws_secret_access_key…).
 * Over-redaction is acceptable by design (spec §5).
 */
export const SENSITIVE_FIELD_STEMS = [
  'password', 'passwd', 'secret', 'token', 'apikey', 'privatekey', 'session', 'sessid', 'cookie',
  'credential', 'authorization', 'signature', 'cardnumber', 'cvv', 'cvc',
  // Passwords, one-time and recovery codes under other names (newPwd, user_pass, otp_code, mfaCode, seed_phrase,
  // code_verifier…). No bare 'pass', 'otp' or 'pin': they sit inside passenger, footprint and shipping.
  'pwd', 'passcode', 'passphrase', 'userpass', 'otpcode', 'mfacode', 'totp', 'verificationcode', 'securitycode',
  'pincode', 'seedphrase', 'mnemonic', 'codeverifier',
];

/**
 * @param {string} name   Field / parameter name as it appears in the payload.
 * @param {string[]} [extra]  Workspace-defined extra names (any casing / separator style).
 */
export function isSensitiveField(name, extra = []) {
  const key = normalizeKey(name);
  if (!key) return false;
  if (extra.some((e) => normalizeKey(e) === key)) return true;
  if (SENSITIVE_FIELD_EXACT.has(key)) return true;
  if (SETTING_OF_A_SECRET.test(key)) return false;
  return SENSITIVE_FIELD_STEMS.some((s) => key.includes(s));
}

/**
 * A setting about a secret rather than the secret: session_replay_sample_rate, sessionTimeout, max_tokens,
 * passwordMinLength, otp_enabled. Matched on the normalized name's ending, after the exact names.
 */
const SETTING_OF_A_SECRET =
  /(?:samplerate|rate|ratio|percent|(?<!ac)count|timeout|ttl|duration|lifespan|expiresin|enabled|disabled|required|minlength|maxlength|length|limit|^(?:max|min|prompt|completion|total|input|output)tokens)$/;

/**
 * A field that holds a phone number (phone, mobileNo, soldToOrBillToTel, companyFaxNo, msisdn…). Its value is masked
 * even without a leading '+', when it is shaped like a number (see maskFieldPhone). hotel, motel and intel end in
 * "tel" without being one.
 * @param {string} name
 */
export function isPhoneField(name) {
  const key = normalizeKey(name);
  if (/(?:ho|mo|in)tel(?:no|number)?$/.test(key)) return false;
  return /phone|mobile|msisdn|whatsapp|cellular|fax|tel(?:no|number)?$/.test(key);
}

export const SENSITIVE_HEADER_EXACT = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-auth-token',
  'x-csrf-token', 'x-xsrf-token',
]);
export const SENSITIVE_HEADER_CONTAINS = ['token', 'secret', 'key', 'session', 'auth', 'signature', 'password'];
/** Headers that match a CONTAINS rule but never carry secrets (HTTP/2 pseudo-header = host name). */
export const HEADER_EXCEPTIONS = new Set([':authority', 'authority']);

/**
 * @param {string} name
 * @param {string[]} [extra]  Workspace-defined extra header names (case-insensitive).
 */
export function isSensitiveHeader(name, extra = []) {
  const lower = String(name).toLowerCase();
  if (HEADER_EXCEPTIONS.has(lower)) return false;
  if (SENSITIVE_HEADER_EXACT.has(lower)) return true;
  if (SENSITIVE_HEADER_CONTAINS.some((s) => lower.includes(s))) return true;
  return extra.some((e) => e.toLowerCase() === lower);
}

export const SENSITIVE_URL_PARAMS = new Set([
  'token', 'access_token', 'refresh_token', 'id_token', 'code', 'key', 'api_key', 'apikey',
  'signature', 'sig', 'password', 'pass', 'secret', 'session', 'sessionid', 'auth', 'jwt',
]);

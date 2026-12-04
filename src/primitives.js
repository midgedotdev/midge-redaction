/** Placeholder written in place of every redacted value. */
export const REDACTED = '[REDACTED]';

/**
 * Luhn checksum over the digits of `value` (non-digits are ignored).
 * @param {string} value
 * @returns {boolean}
 */
export function isLuhnValid(value) {
  const digits = value.replace(/\D/g, '');
  if (digits.length === 0) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Keeps the first character of the local part and the whole domain.
 * @param {string} email
 * @returns {string}
 */
export function maskEmail(email) {
  const at = Math.max(email.lastIndexOf('@'), email.lastIndexOf('%40')); // %40: an address inside an encoded URL
  if (at < 1) return email;
  return `${email[0]}***${email.slice(at)}`;
}

/**
 * Masks an international phone number that starts with '+'.
 * With separators: keeps the country code group, the first national digit,
 * the last two digits and every separator. Without separators: keeps '+',
 * the first three digits and the last two.
 * @param {string} phone
 * @returns {string}
 */
export function maskPhone(phone) {
  if (!phone.startsWith('+')) return phone;
  const chars = [...phone];
  const digitIdx = [];
  chars.forEach((c, i) => {
    if (c >= '0' && c <= '9') digitIdx.push(i);
  });
  if (digitIdx.length < 4) return phone;

  const keep = new Set(digitIdx.slice(-2));
  const hasSeparators = /[^\d+]/.test(phone);
  if (hasSeparators) {
    // Country code = digits right after '+' up to the first non-digit.
    let i = 1;
    while (i < chars.length && chars[i] >= '0' && chars[i] <= '9') {
      keep.add(i);
      i++;
    }
    const firstNational = digitIdx.find((idx) => idx > i);
    if (firstNational !== undefined) keep.add(firstNational);
  } else {
    digitIdx.slice(0, 3).forEach((idx) => keep.add(idx));
  }
  return chars
    .map((c, i) => (c >= '0' && c <= '9' && !keep.has(i) ? '*' : c))
    .join('');
}

/**
 * The value of a phone field (isPhoneField) masked, or null when it isn't shaped like a phone number: 7+ digits with
 * only spaces, dashes, dots, slashes, brackets, commas and semicolons between them (one field may hold two numbers,
 * "038 493159038 494076"), not a date. '+' numbers go through maskPhone;
 * national ones keep only their separators and last two digits ("0-2324-0781" → "*-****-**81").
 * @param {string} value
 * @returns {string | null}
 */
export function maskFieldPhone(value) {
  if (!/^[+(]?\d[\d ().,;\/-]{5,80}$/.test(value) || /^\d{4}[-/.]\d{2}[-/.]\d{2}/.test(value)) return null;
  const digits = value.replace(/\D/g, '').length;
  if (digits < 7) return null;
  if (value.startsWith('+')) return maskPhone(value);
  let left = digits - 2;
  return value.replace(/\d/g, (d) => (left-- > 0 ? '*' : d));
}

/**
 * True for 13–19 digits that pass Luhn AND start like a payment card. The first digit is the
 * ISO/IEC 7812 major industry identifier: 2–6 are bank and payment cards (Mir, Mastercard,
 * Amex, JCB, Diners, Visa, Discover, UnionPay, Maestro); 1 is only UATP, which has 15 digits.
 * This keeps millisecond timestamps, snowflake ids and other Luhn-valid ids readable.
 * @param {string} value
 */
export function isLikelyCardNumber(value) {
  const digits = String(value).replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19 || !isLuhnValid(digits)) return false;
  const mii = digits.charCodeAt(0) - 48;
  return (mii >= 2 && mii <= 6) || (mii === 1 && digits.length === 15);
}

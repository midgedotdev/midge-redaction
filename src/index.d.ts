export type RuleId =
  | 'header' | 'cookie' | 'urlParam' | 'urlUserinfo' | 'bodyField' | 'jwt' | 'card'
  | 'apiKey' | 'bearer' | 'privateKey' | 'email' | 'phone' | 'custom';

export interface Report {
  count(rule: RuleId, n?: number): void;
  toJSON(): Partial<Record<RuleId, number>>;
}

export interface RedactOptions {
  report?: Report;
  extraFieldNames?: string[];
  extraHeaderNames?: string[];
}

export const REDACTED: '[REDACTED]';
export function isLuhnValid(value: string): boolean;
export function isLikelyCardNumber(value: string): boolean;
export function maskEmail(email: string): string;
/** Replaces values known to be secret (typed into a password field), also URL-encoded and JSON-escaped. */
export function redactSecretValues(text: string, values: Iterable<string>): string;
export function maskPhone(phone: string): string;
export function createReport(): Report;
export function redactText(text: string, opts?: { report?: Report; extraFieldNames?: string[] }): string;
export function isSensitiveKey(rawKey: string, extra?: string[]): boolean;
export function normalizeKey(name: string): string;
export function isSensitiveField(name: string, extra?: string[]): boolean;
export function isSensitiveHeader(name: string, extra?: string[]): boolean;
export const SENSITIVE_URL_PARAMS: Set<string>;
export function redactJson(value: unknown, opts?: RedactOptions): unknown;
export function redactBody<T extends string | null | undefined>(body: T, contentType: string | null, opts?: RedactOptions): T;
export function redactHeaders<T extends Array<{ name: string; value: string }> | Record<string, string>>(headers: T, opts?: RedactOptions): T;
export function redactUrl(url: string, opts?: RedactOptions): string;
export function redactHar<T = unknown>(har: T, opts?: RedactOptions): { har: T; report: Partial<Record<RuleId, number>> };
export function createRedactor(opts?: { extraFieldNames?: string[]; extraHeaderNames?: string[] }): {
  text(t: string): string;
  json(v: unknown): unknown;
  body<T extends string | null | undefined>(b: T, contentType: string | null): T;
  headers<T extends Array<{ name: string; value: string }> | Record<string, string>>(h: T): T;
  url(u: string): string;
  har<T = unknown>(h: T): T;
  report(): Partial<Record<RuleId, number>>;
};

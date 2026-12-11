export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;
export const PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

export interface PaymosProblemErrorItem {
  code: string;
  field?: string | null;
  message: string;
}

export interface PaymosProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
  field?: string | null;
  errors?: PaymosProblemErrorItem[];
  trace_id?: string;
}

export type PaymosWebhookSignatureErrorCode =
  | 'missing_secret'
  | 'invalid_options'
  | 'invalid_body'
  | 'invalid_header'
  | 'timestamp_out_of_range'
  | 'signature_mismatch';

export type PaymosWebhookPayloadErrorCode =
  | 'invalid_utf8'
  | 'invalid_json'
  | 'invalid_payload';

const REDACTED = '[REDACTED]';
const MAX_OBFUSCATION_DECODE_PASSES = 6;
// Fixed-length lookbehinds (strict O(N), zero unanchored quantifiers) permit matches at normal
// non-identifier boundaries as well as right after JSON whitespace escapes (\b,\f,\n,\r,\t) or
// refused C0/DEL/C1 control-character escape sequences (%00..%1F/%7F/%80..%9F, \u00.., \x..).
const SECRET_PATTERN =
  /(?:(?<![A-Za-z0-9_])|(?<=(?<!\\)\\[bfnrt])|(?<=%(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\u00(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\x(?:[0189][0-9a-fA-F]|7[fF])))(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})(?![A-Za-z0-9_+/=-])/gi;
const AUTH_HEADER_PATTERN = /(HMAC-SHA256\s+)[^\s,"'}]+/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;
const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const PRE_REDACTED_HEADERS = new WeakSet<Headers>();

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rfc3986EncodeSecret(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function replaceCaseInsensitivePercentVariant(target: string, encoded: string): string {
  if (!encoded.includes('%')) {
    return target.split(encoded).join(REDACTED);
  }
  const pattern = encoded
    .split(/(%[0-9a-fA-F]{2})/g)
    .map((part) => {
      if (/^%[0-9a-fA-F]{2}$/.test(part)) {
        const upper = part.toUpperCase();
        const lower = part.toLowerCase();
        return upper === lower
          ? escapeRegExp(part)
          : `(?:${escapeRegExp(upper)}|${escapeRegExp(lower)})`;
      }
      return escapeRegExp(part);
    })
    .join('');
  return target.replace(new RegExp(pattern, 'g'), REDACTED);
}

/**
 * Redacts explicit secret values (sorted longest-first) in verbatim, JSON-escaped,
 * JSON slash-escaped (`\/`), and case-insensitive URL-encoded forms.
 */
function redactExplicitSecrets(input: string, secrets: readonly string[]): string {
  const sorted = [...secrets]
    .filter((s): s is string => typeof s === 'string' && s.length > 0)
    .sort((a, b) => b.length - a.length);

  let output = input;
  for (const secret of sorted) {
    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded !== secret && urlEncoded.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, urlEncoded);
    }

    const rfc3986 = rfc3986EncodeSecret(secret);
    if (rfc3986 !== urlEncoded && rfc3986 !== secret && rfc3986.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, rfc3986);
    }

    const slashEscaped = secret.replaceAll('/', '\\/');
    if (slashEscaped !== secret) {
      output = output.split(slashEscaped).join(REDACTED);
    }

    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret && jsonEscaped.length > 0) {
      output = output.split(jsonEscaped).join(REDACTED);
      const jsonSlashEscaped = jsonEscaped.replaceAll('/', '\\/');
      if (jsonSlashEscaped !== jsonEscaped) {
        output = output.split(jsonSlashEscaped).join(REDACTED);
      }
    }

    output = output.split(secret).join(REDACTED);
  }

  return output;
}

function redactSecretPatterns(input: string): string {
  return input
    .replace(AUTH_HEADER_PATTERN, `$1${REDACTED}`)
    .replace(SECRET_PATTERN, REDACTED);
}

function decodePrintableCodePoint(hex: string, fallback: string): string {
  const code = Number.parseInt(hex, 16);
  // Never decode C0 (0x00..0x1F), DEL (0x7F), or C1 (0x80..0x9F) control characters
  // (e.g. ANSI ESC \u001b, 8-bit CSI \u009b, NEL \u0085, CR/LF \u000d/\u000a) so
  // redaction cannot introduce terminal escape or log-injection control bytes.
  if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
    return fallback;
  }
  return String.fromCharCode(code);
}

/**
 * Iteratively decodes printable obfuscation layers in a bounded fixed-point loop:
 * - JSON Unicode escapes (`\uXXXX`, `\\uXXXX`, `\u005cu0073`)
 * - Hex escapes (`\xXX`, `\\xXX`)
 * - JSON escaped forward slashes (`\/` -> `/`)
 * - Percent-encoding (`%XX`, including multi-encoded `%25XX`)
 *
 * Backslash runs are anchored with `(?<!\\)` to guarantee linear O(N) scanning.
 * Control-character escapes (C0, DEL, C1) are left untouched, and malformed `%` sequences never throw.
 */
function decodeObfuscationsBounded(
  input: string,
  maxPasses = MAX_OBFUSCATION_DECODE_PASSES,
): string {
  let current = input;
  for (let pass = 0; pass < maxPasses; pass += 1) {
    let next = current.replace(/(?<!\\)\\+u([0-9a-fA-F]{4})/g, (match, hex: string) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/(?<!\\)\\+x([0-9a-fA-F]{2})/g, (match, hex: string) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/\\\//g, '/');
    next = next.replace(/%([0-9a-fA-F]{2})/g, (match, hex: string) =>
      decodePrintableCodePoint(hex, match),
    );
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

/**
 * Redacts explicit secret values and recognizable Paymos credential patterns (`pk_*`, `rk_*`,
 * `sk_*`, `whsec_*`, `HMAC-SHA256 ...`) across verbatim, JSON-escaped, slash-escaped,
 * single-/multi-level Unicode/hex-escaped, and single-/multi-level percent-encoded forms —
 * without corrupting benign JSON escapes or introducing raw ANSI/CRLF control characters.
 */
export function redactSecrets(input: string, secrets: readonly string[] = []): string {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }

  // 1. Redact explicit secrets first so regex prefix matching cannot clip an obfuscated tail.
  const afterExplicit = redactExplicitSecrets(input, secrets);
  // 2. Redact recognizable credential patterns directly on the non-decoded string.
  const directRedacted = redactSecretPatterns(afterExplicit);
  // 3. Decode obfuscation layers from the PRE-pattern string and redact both explicit + patterns.
  const decoded = decodeObfuscationsBounded(afterExplicit);
  const decodedRedacted = redactSecretPatterns(redactExplicitSecrets(decoded, secrets));

  // 4. Only switch to the decoded result when decoding actually exposed additional secret material
  //    not already completely caught by direct redaction (preserving valid JSON escapes otherwise).
  if (decodedRedacted !== decoded && decodeObfuscationsBounded(directRedacted) !== decodedRedacted) {
    return decodedRedacted;
  }

  return directRedacted;
}

/**
 * Produces a sanitized copy of HTTP headers with sensitive headers and secrets redacted.
 */
export function sanitizeHeaders(headers: Headers, secrets: readonly string[] = []): Headers {
  const safe = new Headers();
  headers.forEach((value, key) => {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe.set(key, REDACTED);
    } else {
      safe.set(key, redactSecrets(value, secrets));
    }
  });
  return safe;
}

/**
 * Wraps an arbitrary error cause so raw credential strings or socket metadata cannot leak.
 */
export function sanitizeErrorCause(
  cause: unknown,
  secrets: readonly string[] = [],
): Error | undefined {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(redactSecrets(cause.message, secrets));
    safeCause.name = redactSecrets(cause.name || 'Error', secrets);
    return safeCause;
  }
  return new Error(redactSecrets(String(cause), secrets));
}

export function normalizeProblemErrors(
  rawErrors: unknown,
  secrets: readonly string[] = [],
): PaymosProblemErrorItem[] {
  if (!Array.isArray(rawErrors)) {
    return [];
  }

  const valid: PaymosProblemErrorItem[] = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const record = item as Record<string, unknown>;
    const code = typeof record.code === 'string' ? redactSecrets(record.code, secrets) : '';
    const message =
      typeof record.message === 'string' ? redactSecrets(record.message, secrets) : '';
    const field =
      typeof record.field === 'string'
        ? redactSecrets(record.field, secrets)
        : record.field === null
          ? null
          : undefined;
    if (code !== '' || message !== '') {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function redactProblemDetails(
  problem: PaymosProblemDetails | null,
  secrets: readonly string[] = [],
): PaymosProblemDetails | null {
  if (problem === null || typeof problem !== 'object' || Array.isArray(problem)) {
    return null;
  }

  const cloned: PaymosProblemDetails = {};
  if (typeof problem.type === 'string') cloned.type = redactSecrets(problem.type, secrets);
  if (typeof problem.title === 'string') cloned.title = redactSecrets(problem.title, secrets);
  if (typeof problem.status === 'number' && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === 'string') cloned.detail = redactSecrets(problem.detail, secrets);
  if (typeof problem.code === 'string') cloned.code = redactSecrets(problem.code, secrets);
  if (typeof problem.field === 'string') {
    cloned.field = redactSecrets(problem.field, secrets);
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === 'string') {
    cloned.trace_id = redactSecrets(problem.trace_id, secrets);
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  }
  return cloned;
}

export function parseProblemDetails(
  rawBody: string,
  secrets: readonly string[] = [],
): PaymosProblemDetails | null {
  if (typeof rawBody !== 'string' || rawBody.trim() === '') {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed as PaymosProblemDetails, secrets);
  } catch {
    return null;
  }
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into non-negative seconds
 * without clamping to the retry sleep ceiling.
 */
function parseRetryAfterSecondsUnbounded(headerValue: string | null, nowMs = Date.now()): number | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : null;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.max(0, Math.ceil((dateMs - nowMs) / 1000));
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into bounded milliseconds
 * suitable for retry sleep timers.
 */
export function parseRetryAfterMs(
  headerValue: string | null,
  nowMs = Date.now(),
  maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
): number | null {
  if (!headerValue) {
    return null;
  }

  const effectiveCap =
    Number.isFinite(maxDelayMs) && maxDelayMs >= 0
      ? Math.min(Math.floor(maxDelayMs), MAX_TIMER_DELAY_MS)
      : DEFAULT_MAX_RETRY_DELAY_MS;

  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) {
      return effectiveCap;
    }
    const delayMs = seconds * 1000;
    if (!Number.isFinite(delayMs) || delayMs > effectiveCap) {
      return effectiveCap;
    }
    return delayMs;
  }

  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }

  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, dateMs - nowMs), effectiveCap);
}

export interface PaymosErrorOptions {
  cause?: unknown;
  secrets?: readonly string[];
}

export class PaymosError extends Error {
  constructor(message: string, options?: PaymosErrorOptions) {
    const secrets = options?.secrets ?? [];
    const safeMessage = redactSecrets(message, secrets);
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    const base: Record<string, unknown> = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }
}

export class PaymosConfigurationError extends PaymosError {}

export class PaymosWebhookSignatureError extends PaymosError {
  readonly code: PaymosWebhookSignatureErrorCode;

  constructor(code: PaymosWebhookSignatureErrorCode, message: string, options?: PaymosErrorOptions) {
    super(message, options);
    this.code = code;
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      code: this.code,
    };
  }
}

export class PaymosWebhookPayloadError extends PaymosError {
  readonly code: PaymosWebhookPayloadErrorCode;

  constructor(code: PaymosWebhookPayloadErrorCode, message: string, options?: PaymosErrorOptions) {
    super(message, options);
    this.code = code;
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      code: this.code,
    };
  }
}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly type: string | undefined;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly field: string | null | undefined;
  readonly errors: readonly PaymosProblemErrorItem[];
  readonly traceId: string | undefined;
  readonly problem: PaymosProblemDetails | null;
  readonly headers: Headers;
  readonly rawBody: string;

  constructor(
    status: number,
    message: string,
    problem: PaymosProblemDetails | null,
    headers: Headers,
    rawBody: string,
    secrets: readonly string[] = [],
  ) {
    const isPreRedacted = PRE_REDACTED_HEADERS.delete(headers);
    super(message, { secrets });
    const safeProblem = isPreRedacted ? problem : redactProblemDetails(problem, secrets);
    this.status = status;
    this.problem = safeProblem;
    this.type = safeProblem?.type;
    this.code = safeProblem?.code;
    this.title = safeProblem?.title;
    this.detail = safeProblem?.detail;
    this.field = safeProblem?.field;
    this.errors = safeProblem?.errors ?? [];
    this.traceId = safeProblem?.trace_id;
    this.headers = isPreRedacted ? headers : sanitizeHeaders(headers, secrets);
    this.rawBody = isPreRedacted ? rawBody : redactSecrets(rawBody, secrets);
  }

  get retryAfterSeconds(): number | null {
    return parseRetryAfterSecondsUnbounded(this.headers.get('retry-after'));
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      type: this.type,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      message: this.message,
    };
  }
}

export function buildApiError(
  status: number,
  rawBody: string,
  headers: Headers,
  secrets: readonly string[] = [],
): PaymosApiError {
  // Parse the original raw JSON BEFORE decoding/redacting rawBody so JSON containing `\uXXXX`
  // sequences parses cleanly into `problem` (whose fields are individually redacted).
  const problem = parseProblemDetails(rawBody, secrets);
  const safeBody = redactSecrets(rawBody, secrets);
  const safeHeaders = sanitizeHeaders(headers, secrets);
  PRE_REDACTED_HEADERS.add(safeHeaders);
  if (problem) {
    const normalizedErrors = problem.errors ?? [];
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join('; ')
        : '';
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status})`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, safeHeaders, safeBody, secrets);
  }
  return new PaymosApiError(
    status,
    `Paymos API returned HTTP ${status}.`,
    null,
    safeHeaders,
    safeBody,
    secrets,
  );
}

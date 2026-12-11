import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { PaymosWebhookPayloadError, PaymosWebhookSignatureError } from './errors.js';
import {
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  type PaymosKnownWebhookEventType,
  type PaymosWebhookEvent,
  type QueryParams,
} from './types.js';

export const PAYMOS_REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Null-prototype lookup table + Set so Object.prototype keys ("toString", "constructor", "__proto__")
// can never bypass canonical event type validation.
const CANONICAL_EVENT_TYPE_TABLE: Record<string, true> = Object.create(null) as Record<string, true>;
const CANONICAL_EVENT_TYPE_SET = new Set<string>();
for (const eventType of PAYMOS_WEBHOOK_EVENT_TYPES) {
  CANONICAL_EVENT_TYPE_TABLE[eventType] = true;
  CANONICAL_EVENT_TYPE_SET.add(eventType);
}

const PROTOTYPE_PROPERTY_NAMES = new Set<string>([
  '__proto__',
  'constructor',
  'prototype',
  ...Object.getOwnPropertyNames(Object.prototype),
]);

export interface VerifyWebhookOptions {
  /** Allowed clock skew / replay window in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Current Unix timestamp in seconds. Defaults to `Math.floor(Date.now() / 1000)`. */
  nowSeconds?: number;
}

export interface ConstructWebhookEventOptions extends VerifyWebhookOptions {
  /**
   * When `false` (default), enforces that `event_type` is one of the 18 canonical Paymos
   * webhook event types. Set to `true` to accept future event types while still rejecting
   * prototype property names and invalid envelopes.
   */
  allowUnknownEventTypes?: boolean;
}

export interface ParseWebhookPayloadOptions {
  allowUnknownEventTypes?: boolean;
}

export interface ParsedWebhookSignature {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface SignRequestInput {
  apiKey: string;
  apiSecret: string;
  timestamp: string | number;
  method: string;
  path: string;
  query?: string;
  body?: string | Uint8Array;
}

export interface SignedRequestHeaders {
  Authorization: string;
  'X-Request-Timestamp': string;
  signature: string;
  stringToSign: string;
}

function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Encodes a single URI path segment per RFC 3986.
 */
export function encodePathSegment(value: string): string {
  return rfc3986Encode(value);
}

/**
 * Builds a canonical RFC 3986 query string with sorted keys and sorted repeated values.
 * Returns `""` when empty or `"?..."` with a leading question mark when non-empty.
 */
export function buildCanonicalQuery(params: QueryParams): string {
  const parts: string[] = [];
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const key of keys) {
    const raw = params[key];
    if (raw === undefined || raw === null) {
      continue;
    }

    const values = Array.isArray(raw)
      ? [...raw].map(String).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      : [String(raw)];

    if (values.length === 0) {
      throw new TypeError(`Paymos query filter "${key}" cannot be an empty array.`);
    }

    for (const val of values) {
      if (val === '') {
        throw new TypeError(`Paymos query filter "${key}" cannot be empty.`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(val)}`);
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

/**
 * Computes lowercase hex SHA-256 of the exact request body bytes.
 * Returns the empty string `""` for an empty body (never the SHA-256 hash of `""`).
 */
export function sha256BodyHash(body: string | Uint8Array = ''): string {
  if (typeof body === 'string') {
    if (body.length === 0) {
      return '';
    }
    return createHash('sha256').update(body, 'utf8').digest('hex');
  }

  if (body.byteLength === 0) {
    return '';
  }
  return createHash('sha256').update(body).digest('hex');
}

/**
 * Builds the canonical Paymos string-to-sign:
 * `"{timestamp}\n{UPPER_METHOD}\n{path}\n{query}\n{body_sha256_hex_or_empty}"`.
 */
export function buildStringToSign(
  timestamp: string | number,
  method: string,
  path: string,
  query = '',
  body: string | Uint8Array = '',
): string {
  const bodyHash = sha256BodyHash(body);
  return `${String(timestamp)}\n${method.toUpperCase()}\n${path}\n${query}\n${bodyHash}`;
}

/**
 * Computes the base64-encoded HMAC-SHA256 signature for a Paymos canonical string-to-sign.
 */
export function signCanonicalString(apiSecret: string, stringToSign: string): string {
  if (
    typeof apiSecret !== 'string' ||
    apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(apiSecret)
  ) {
    throw new TypeError(
      'Paymos apiSecret must be a non-empty string without control characters.',
    );
  }
  return createHmac('sha256', apiSecret).update(stringToSign, 'utf8').digest('base64');
}

function normalizeCanonicalTimestamp(timestamp: string | number): string {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return String(timestamp);
  }

  if (typeof timestamp === 'string') {
    if (!CANONICAL_NON_NEGATIVE_INT_RE.test(timestamp)) {
      throw new TypeError(
        'Paymos request timestamp must be a canonical non-negative integer string.',
      );
    }
    const parsed = Number(timestamp);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return timestamp;
  }

  throw new TypeError(
    'Paymos request timestamp must be a non-negative safe integer or integer string.',
  );
}

/**
 * Computes the canonical `Authorization` (`HMAC-SHA256 {api_key}:{base64_signature}`) and
 * `X-Request-Timestamp` headers for a Paymos Merchant API request.
 */
export function signRequestHeaders(input: SignRequestInput): SignedRequestHeaders {
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      'Paymos apiKey must be a non-empty string without whitespace, colons, or control characters.',
    );
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(input.apiSecret)
  ) {
    throw new TypeError(
      'Paymos apiSecret must be a non-empty string without control characters.',
    );
  }

  const timestampStr = normalizeCanonicalTimestamp(input.timestamp);
  const query = input.query ?? '';
  const body = input.body ?? '';
  const stringToSign = buildStringToSign(timestampStr, input.method, input.path, query, body);
  const signature = signCanonicalString(input.apiSecret, stringToSign);

  return {
    Authorization: `HMAC-SHA256 ${input.apiKey}:${signature}`,
    'X-Request-Timestamp': timestampStr,
    signature,
    stringToSign,
  };
}

/**
 * Returns `true` if `value` is one of the 18 canonical Paymos webhook event types.
 * Uses a null-prototype lookup table and Set so `Object.prototype` keys always return `false`.
 */
export function isPaymosWebhookEventType(value: unknown): value is PaymosKnownWebhookEventType {
  if (typeof value !== 'string') {
    return false;
  }
  return CANONICAL_EVENT_TYPE_TABLE[value] === true && CANONICAL_EVENT_TYPE_SET.has(value);
}

function toRawBuffer(rawBody: unknown): Buffer | null {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8');
  }
  return null;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-char-hex}` with
 * optional multi-`v1=` rotation). Returns `null` on missing, malformed, duplicate `t=`,
 * non-integer `t`, or non-64-hex `v1` values.
 */
export function parseWebhookSignatureHeader(
  header: string | string[] | undefined,
): ParsedWebhookSignature | null {
  if (typeof header !== 'string' || header.trim() === '') {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(',')) {
    const part = rawPart.trim();
    if (part === '') {
      return null;
    }

    const eqIndex = part.indexOf('=');
    if (eqIndex < 1) {
      return null;
    }

    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (key === '' || value === '') {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1) {
        return null;
      }
      if (!CANONICAL_NON_NEGATIVE_INT_RE.test(value)) {
        return null;
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return null;
      }
      timestamp = parsed;
    } else if (key === 'v1') {
      if (!HEX_64_RE.test(value)) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Verifies a Paymos webhook `X-Webhook-Signature` header over the exact raw request body bytes.
 * Fails closed by throwing `PaymosWebhookSignatureError` on missing secret, invalid options,
 * malformed header, replay window violation, or HMAC mismatch.
 */
export function assertValidWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: VerifyWebhookOptions = {},
): { readonly timestamp: number } {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new PaymosWebhookSignatureError(
      'missing_secret',
      'Webhook signing secret is not configured.',
    );
  }

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds;

  if (
    typeof toleranceSeconds !== 'number' ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook toleranceSeconds must be an integer between ${PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS} and ${PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
      { secrets: [secret] },
    );
  }

  const nowSeconds =
    options.nowSeconds === undefined
      ? Math.floor(Date.now() / 1000)
      : options.nowSeconds;

  if (
    typeof nowSeconds !== 'number' ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 0
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      'Webhook nowSeconds must be a non-negative integer Unix timestamp.',
      { secrets: [secret] },
    );
  }

  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new PaymosWebhookSignatureError(
      'invalid_body',
      'Webhook rawBody must be a string, Buffer, or Uint8Array.',
      { secrets: [secret] },
    );
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (!parsed) {
    throw new PaymosWebhookSignatureError(
      'invalid_header',
      'X-Webhook-Signature header is missing or malformed.',
      { secrets: [secret] },
    );
  }

  if (Math.abs(nowSeconds - parsed.timestamp) > toleranceSeconds) {
    throw new PaymosWebhookSignatureError(
      'timestamp_out_of_range',
      'Webhook timestamp is outside the allowed replay window.',
      { secrets: [secret] },
    );
  }

  const expected = createHmac('sha256', secret)
    .update(`${parsed.timestamp}.`)
    .update(bodyBuffer)
    .digest();

  let matched = false;
  for (const sig of parsed.signatures) {
    const candidate = Buffer.from(sig, 'hex');
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      matched = true;
    }
  }

  if (!matched) {
    throw new PaymosWebhookSignatureError(
      'signature_mismatch',
      'Webhook signature does not match payload.',
      { secrets: [secret] },
    );
  }

  return { timestamp: parsed.timestamp };
}

/**
 * Verifies a Paymos webhook `X-Webhook-Signature` header over the exact raw request body bytes.
 * Always fails closed, returning `false` on any invalid secret, header, timestamp, or HMAC.
 */
export function verifyWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: VerifyWebhookOptions = {},
): boolean {
  try {
    assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
    return true;
  } catch {
    return false;
  }
}

/**
 * Decodes and validates a Paymos webhook JSON payload envelope:
 * - Valid UTF-8 JSON object (never `null`, array, or primitive)
 * - Own properties: `event_id` (non-empty string), `event_type` (one of the 18 canonical Paymos
 *   event types unless `allowUnknownEventTypes: true`), `version >= 1`, `occurred_at >= 0`,
 *   and `data` (plain non-null non-array object).
 */
export function parseWebhookPayload<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
  options: ParseWebhookPayloadOptions = {},
): PaymosWebhookEvent<TData> {
  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null || bodyBuffer.byteLength === 0) {
    throw new PaymosWebhookPayloadError('invalid_payload', 'Webhook payload cannot be empty.');
  }

  let decodedText: string;
  try {
    decodedText = STRICT_UTF8_DECODER.decode(bodyBuffer);
  } catch (error) {
    throw new PaymosWebhookPayloadError('invalid_utf8', 'Webhook payload is not valid UTF-8.', {
      cause: error,
    });
  }

  let parsed: unknown;
  try {
    const jsonText = decodedText.startsWith('\uFEFF') ? decodedText.slice(1) : decodedText;
    parsed = JSON.parse(jsonText);
  } catch (error) {
    throw new PaymosWebhookPayloadError('invalid_json', 'Webhook payload is not valid JSON.', {
      cause: error,
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook payload must be a JSON object.',
    );
  }

  const obj = parsed as Record<string, unknown>;
  const hasOwn = (key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key);

  if (
    !hasOwn('event_id') ||
    typeof obj.event_id !== 'string' ||
    obj.event_id.trim() === '' ||
    CONTROL_CHAR_RE.test(obj.event_id)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_id" must be a non-empty string.',
    );
  }

  if (
    !hasOwn('event_type') ||
    typeof obj.event_type !== 'string' ||
    obj.event_type.trim() === '' ||
    PROTOTYPE_PROPERTY_NAMES.has(obj.event_type)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is missing or invalid.',
    );
  }

  if (!options.allowUnknownEventTypes && !isPaymosWebhookEventType(obj.event_type)) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is not a recognized Paymos webhook event type.',
    );
  }

  if (
    !hasOwn('version') ||
    typeof obj.version !== 'number' ||
    !Number.isSafeInteger(obj.version) ||
    obj.version < 1
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "version" must be an integer >= 1.',
    );
  }

  if (
    !hasOwn('occurred_at') ||
    typeof obj.occurred_at !== 'number' ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "occurred_at" must be a non-negative integer.',
    );
  }

  if (
    !hasOwn('data') ||
    obj.data === null ||
    typeof obj.data !== 'object' ||
    Array.isArray(obj.data)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "data" must be a JSON object.',
    );
  }

  return parsed as PaymosWebhookEvent<TData>;
}

/**
 * Verifies the `X-Webhook-Signature` header over exact raw bytes FIRST and then parses
 * and validates the Paymos webhook event envelope.
 */
export function constructWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | undefined,
  secret: string | undefined,
  options: ConstructWebhookEventOptions = {},
): PaymosWebhookEvent<TData> {
  assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
  return parseWebhookPayload<TData>(rawBody, {
    allowUnknownEventTypes: options.allowUnknownEventTypes,
  });
}

import { isNativeError } from 'node:util/types';
import type {
  Plugin,
  ReqRef,
  ReqRefDefaults,
  Request,
  ResponseObject,
  ResponseToolkit,
  ResponseValue,
  RouteOptionsAccess,
  Server,
  ServerApplicationState,
  ServerRoute,
} from '@hapi/hapi';
import { PaymosClient } from './client.js';
import {
  assertValidWebhookSignature,
  constructWebhookEvent,
  parseWebhookPayload,
  verifyWebhookSignature,
  type ConstructWebhookEventOptions,
  type VerifyWebhookOptions,
} from './crypto.js';
import { InMemoryDedupStore, type WebhookDedupStore } from './dedup.js';
import {
  PAYMOS_PROBLEM_TYPE_BASE,
  PaymosConfigurationError,
  PaymosWebhookSignatureError,
} from './errors.js';
import {
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  type PaymosRetryOptions,
  type PaymosWebhookEvent,
} from './types.js';

const PLUGIN_NAME = '@paymos/hapi';
const PLUGIN_VERSION = '1.0.0';
const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const INVALID_ROUTE_PATH_RE = /[?#\s\u0000-\u001f\u007f]/;

const HTTP_TITLES = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  409: 'Conflict',
  413: 'Payload Too Large',
  500: 'Internal Server Error',
} as const;

type ProblemStatus = keyof typeof HTTP_TITLES;
type PaymosEnvironment = 'live' | 'test';

function classifyCredentialEnvironment(value: unknown): PaymosEnvironment | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (/^(?:pk|rk|sk|whsec)_live_/i.test(trimmed)) {
    return 'live';
  }
  if (/^(?:pk|rk|sk|whsec)_test_/i.test(trimmed)) {
    return 'test';
  }
  return null;
}

function parseExplicitEnvironment(
  rawValue: unknown,
): { present: boolean; value: PaymosEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null };
  }
  if (typeof rawValue !== 'string') {
    return { present: true, value: null };
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized === '') {
    return { present: false, value: null };
  }
  if (normalized === 'live' || normalized === 'production' || normalized === 'prod') {
    return { present: true, value: 'live' };
  }
  if (normalized === 'test' || normalized === 'sandbox') {
    return { present: true, value: 'test' };
  }
  return { present: true, value: null };
}

function resolveConsistentEnvironment(
  sources: {
    environment?: unknown;
    apiKey?: unknown;
    apiSecret?: unknown;
    payoutApiKey?: unknown;
    payoutApiSecret?: unknown;
    inheritedEnvironment?: PaymosEnvironment | null;
    webhookSecret?: unknown;
  },
  contextLabel: string,
): { configuredEnvironment: PaymosEnvironment | null; expectedEnvironment: PaymosEnvironment | null } {
  const parsedEnv = parseExplicitEnvironment(sources.environment);
  if (parsedEnv.present && parsedEnv.value === null) {
    throw new PaymosConfigurationError(
      `${contextLabel} environment must be "production"/"live" or "sandbox"/"test".`,
    );
  }

  const configuredCandidates: PaymosEnvironment[] = [];
  if (parsedEnv.value !== null) {
    configuredCandidates.push(parsedEnv.value);
  }
  for (const credential of [
    sources.apiKey,
    sources.apiSecret,
    sources.payoutApiKey,
    sources.payoutApiSecret,
  ]) {
    const env = classifyCredentialEnvironment(credential);
    if (env !== null) {
      configuredCandidates.push(env);
    }
  }
  if (sources.inheritedEnvironment) {
    configuredCandidates.push(sources.inheritedEnvironment);
  }

  let configuredEnvironment: PaymosEnvironment | null = null;
  for (const candidate of configuredCandidates) {
    if (configuredEnvironment !== null && configuredEnvironment !== candidate) {
      throw new PaymosConfigurationError(
        `${contextLabel} credentials and environment settings belong to different Paymos environments (live vs test).`,
      );
    }
    configuredEnvironment = candidate;
  }

  const secretEnv = classifyCredentialEnvironment(sources.webhookSecret);
  if (
    configuredEnvironment !== null &&
    secretEnv !== null &&
    configuredEnvironment !== secretEnv
  ) {
    throw new PaymosConfigurationError(
      `${contextLabel} webhookSecret prefix (whsec_${secretEnv}_*) conflicts with the configured Paymos ${configuredEnvironment} environment.`,
    );
  }

  return {
    configuredEnvironment,
    expectedEnvironment: configuredEnvironment ?? secretEnv,
  };
}

function isEventEnvironmentValid(
  event: PaymosWebhookEvent<unknown>,
  expectedEnvironment: PaymosEnvironment,
): boolean {
  const eventData =
    event.data !== null && typeof event.data === 'object' && !Array.isArray(event.data)
      ? (event.data as Record<string, unknown>)
      : null;
  const expectedIsTest = expectedEnvironment === 'test';
  return (
    eventData !== null &&
    Object.prototype.hasOwnProperty.call(eventData, 'is_test') &&
    typeof eventData.is_test === 'boolean' &&
    eventData.is_test === expectedIsTest
  );
}

interface BoomLike {
  readonly isBoom: true;
  readonly output: {
    readonly statusCode: number;
  };
}

interface HapiResponseObjectLike {
  readonly statusCode: number | null;
  readonly variety: string;
  readonly source?: unknown;
  readonly settings?: {
    readonly passThrough?: boolean;
  };
  readonly code: (statusCode: number) => unknown;
  readonly header: (name: string, value: string) => unknown;
  readonly takeover: () => unknown;
}

function isBoomLike(value: unknown): value is BoomLike {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (candidate.isBoom !== true) {
    return false;
  }
  const output = candidate.output;
  return (
    output !== null &&
    typeof output === 'object' &&
    typeof (output as Record<string, unknown>).statusCode === 'number'
  );
}

function isHapiResponseObject(value: unknown): value is HapiResponseObjectLike {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    (candidate.statusCode === null || typeof candidate.statusCode === 'number') &&
    typeof candidate.variety === 'string' &&
    typeof candidate.code === 'function' &&
    typeof candidate.header === 'function' &&
    typeof candidate.takeover === 'function'
  );
}

function getEffectiveResponseStatusCode(value: unknown): number | null {
  if (isHapiResponseObject(value)) {
    if (typeof value.statusCode === 'number') {
      return value.statusCode;
    }
    if (
      value.statusCode === null &&
      value.variety === 'stream' &&
      value.settings?.passThrough !== false &&
      value.source !== null &&
      typeof value.source === 'object' &&
      typeof (value.source as Record<string, unknown>).statusCode === 'number'
    ) {
      const sourceStatus = (value.source as Record<string, unknown>).statusCode as number;
      return sourceStatus > 0 ? sourceStatus : 200;
    }
    return 200;
  }

  if (
    value !== null &&
    typeof value === 'object' &&
    typeof (value as Record<string, unknown>).pipe === 'function' &&
    typeof (value as Record<string, unknown>).statusCode === 'number'
  ) {
    const streamStatus = (value as Record<string, unknown>).statusCode as number;
    return streamStatus > 0 ? streamStatus : 200;
  }

  return null;
}

function extractBoomStatusCode(value: unknown): number | undefined {
  return isBoomLike(value) ? value.output.statusCode : undefined;
}

function hasDuplicateRawHeader(rawHeaders: readonly string[] | undefined, lowerName: string): boolean {
  if (!Array.isArray(rawHeaders)) {
    return false;
  }
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (typeof name === 'string' && name.toLowerCase() === lowerName) {
      count += 1;
      if (count > 1) {
        return true;
      }
    }
  }
  return false;
}

function joinRoutePrefix(prefix: string | undefined, path: string): string {
  if (!prefix) {
    return path;
  }
  // Exact parity with @hapi/hapi lib/route.js:
  // realm.modifiers.route.prefix + (route.path !== '/' ? route.path : '')
  return path === '/' ? prefix : `${prefix}${path}`;
}

function sendProblem(
  h: ResponseToolkit,
  status: ProblemStatus,
  code: string,
  detail: string,
): ResponseObject {
  return h
    .response({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${code}`,
      title: HTTP_TITLES[status],
      status,
      detail,
      code,
    })
    .code(status)
    .type('application/problem+json; charset=utf-8')
    .header('x-content-type-options', 'nosniff')
    .header('cache-control', 'no-store');
}

export interface VerifyPaymosWebhookOptions extends VerifyWebhookOptions {
  /** Override the webhook signing secret configured on the plugin instance. */
  secret?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
}

export interface ConstructPaymosWebhookEventOptions extends ConstructWebhookEventOptions {
  /** Override the webhook signing secret configured on the plugin instance. */
  secret?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
}

export type PaymosWebhookHandler<TData = Record<string, unknown>> = (
  event: PaymosWebhookEvent<TData>,
  request: Request,
  h: ResponseToolkit,
) => unknown | Promise<unknown>;

export interface PaymosWebhookRouteOptions<TData = Record<string, unknown>> {
  /** Route path for Paymos webhook deliveries (e.g. `"/webhooks/paymos"`). */
  path: string;
  /**
   * Webhook signing secret (`whsec_*`).
   * If omitted and not inherited from plugin options, deliveries fail closed with HTTP `401 invalid_signature`.
   */
  webhookSecret?: string;
  /** Optional Paymos API key (`pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`) for webhook environment parity. */
  apiKey?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Maximum webhook payload size in bytes. Defaults to `1048576` (1 MiB). */
  maxPayloadBytes?: number;
  /**
   * Invoked ONLY after raw-body `X-Webhook-Signature` verification, envelope validation,
   * and deduplication acquisition succeed.
   */
  onEvent: PaymosWebhookHandler<TData>;
  /**
   * Deduplication store with in-flight tracking (`InMemoryDedupStore` by default).
   * Pass a custom `WebhookDedupStore` (e.g. Redis-backed) or `false` to disable built-in deduplication.
   */
  dedupStore?: WebhookDedupStore | false;
  /** Hapi route auth configuration. Defaults to `false` so Paymos HMAC deliveries bypass user auth schemes. */
  auth?: false | string | RouteOptionsAccess;
  /** Allow future unrecognized webhook event types while still validating the envelope. Defaults to `false`. */
  allowUnknownEventTypes?: boolean;
  /** Optional deterministic clock returning Unix seconds for testing. */
  nowSeconds?: () => number;
}

export interface PaymosHapiPluginOptions {
  /** Optional Paymos Payment API key (`pk_test_*` / `pk_live_*`). Omit for webhook-only or payout-only services. */
  apiKey?: string;
  /** Optional Paymos Payment API secret (`sk_test_*` / `sk_live_*`). Required when `apiKey` is provided. */
  apiSecret?: string;
  /** Optional isolated Paymos Payout API key (`rk_test_*` / `rk_live_*`) for withdrawals and balances. */
  payoutApiKey?: string;
  /** Optional isolated Paymos Payout API secret (`sk_test_*` / `sk_live_*`). Required when `payoutApiKey` is provided. */
  payoutApiSecret?: string;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  environment?: string;
  /** Paymos API origin. Defaults to `"https://api.paymos.io"` for both Sandbox and Production. */
  baseUrl?: string;
  /** Per-attempt HTTP timeout across headers + body in milliseconds. Defaults to `30000`. */
  timeoutMs?: number;
  /** Maximum retry attempts (`0..10`). Defaults to `2`. */
  maxRetries?: number;
  /** Optional retry configuration object, or `false` to disable retries. */
  retry?: PaymosRetryOptions | false;
  /** Maximum API response body size in bytes before aborting. Defaults to `10485760` (10 MiB). */
  maxResponseBytes?: number;
  /** Optional custom User-Agent string. */
  userAgent?: string;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry delays (useful in tests). */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** Default Paymos webhook signing secret (`whsec_*`). */
  webhookSecret?: string;
  /** Default webhook replay-window tolerance in seconds (`0..86400`). Defaults to `300`. */
  webhookToleranceSeconds?: number;
  /** Default maximum webhook payload size in bytes. Defaults to `1048576` (1 MiB). */
  webhookMaxPayloadBytes?: number;
  /** Optional built-in hardened Hapi POST route for verified Paymos webhook deliveries. */
  webhookRoute?: PaymosWebhookRouteOptions;
}

export interface PaymosHapiNamespace {
  /** Primary Paymos API client (present when `apiKey` and `apiSecret` are configured). */
  readonly client: PaymosClient | undefined;
  /** Isolated Paymos Payout API client (present when `payoutApiKey` and `payoutApiSecret` are configured). */
  readonly payoutClient: PaymosClient | undefined;
  /** Verifies `X-Webhook-Signature` over exact raw request body bytes (fails closed). */
  readonly verifyWebhook: (
    rawBody: string | Buffer | Uint8Array,
    signatureHeader: string | string[] | undefined,
    options?: VerifyPaymosWebhookOptions,
  ) => boolean;
  /** Verifies `X-Webhook-Signature` and parses/validates the Paymos webhook event envelope. */
  readonly constructWebhookEvent: <TData = Record<string, unknown>>(
    rawBody: string | Buffer | Uint8Array,
    signatureHeader: string | string[] | undefined,
    options?: ConstructPaymosWebhookEventOptions,
  ) => PaymosWebhookEvent<TData>;
  /** Mounted webhook route path (including any route prefix), if `webhookRoute` was configured. */
  readonly webhookRoutePath: string | undefined;
}

declare module '@hapi/hapi' {
  interface Server<A = ServerApplicationState> {
    readonly paymos: PaymosHapiNamespace;
  }

  interface Request<Refs extends ReqRef = ReqRefDefaults> {
    readonly paymos: PaymosHapiNamespace;
  }
}

function assertValidToleranceSeconds(value: number, label: string): void {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS ||
    value > PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `${label} must be an integer between ${PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS} and ${PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }
}

function assertValidMaxPayloadBytes(value: number, label: string): void {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new PaymosConfigurationError(`${label} must be a positive integer.`);
  }
}

async function releaseSafely(store: WebhookDedupStore, eventId: string): Promise<void> {
  try {
    await store.release(eventId);
  } catch {
    // Do not mask the original handler error response.
  }
}

/**
 * Builds a hardened Hapi v21 POST route definition for Paymos webhooks.
 *
 * Configures `payload: { parse: false, output: 'data', maxBytes }` so Hapi delivers the exact
 * raw `Buffer` without JSON-parsing mutation, disables route-level cookie parsing and overrides
 * any server-level payload/state validators, and emits RFC 9457 `application/problem+json`
 * error responses with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
 */
export function createPaymosWebhookRoute<TData = Record<string, unknown>>(
  options: PaymosWebhookRouteOptions<TData>,
): ServerRoute {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new PaymosConfigurationError('createPaymosWebhookRoute options are required.');
  }

  if (typeof options.onEvent !== 'function') {
    throw new PaymosConfigurationError(
      'createPaymosWebhookRoute requires an onEvent(event, request, h) callback.',
    );
  }

  const routePath = options.path;
  if (
    typeof routePath !== 'string' ||
    !routePath.startsWith('/') ||
    INVALID_ROUTE_PATH_RE.test(routePath)
  ) {
    throw new PaymosConfigurationError(
      'Webhook route path must be a non-empty string starting with "/" without query, hash, whitespace, or control characters.',
    );
  }

  const toleranceSeconds =
    options.toleranceSeconds ?? PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  assertValidToleranceSeconds(toleranceSeconds, 'webhookRoute.toleranceSeconds');

  const maxPayloadBytes =
    options.maxPayloadBytes ?? PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES;
  assertValidMaxPayloadBytes(maxPayloadBytes, 'webhookRoute.maxPayloadBytes');

  const dedupStore: WebhookDedupStore | null =
    options.dedupStore === false
      ? null
      : (options.dedupStore ?? new InMemoryDedupStore());

  const webhookSecret = options.webhookSecret;
  const allowUnknownEventTypes = options.allowUnknownEventTypes === true;

  const { expectedEnvironment } = resolveConsistentEnvironment(
    {
      environment: options.environment,
      apiKey: options.apiKey,
      webhookSecret,
    },
    'createPaymosWebhookRoute',
  );

  return {
    method: 'POST',
    path: routePath,
    options: {
      auth: options.auth ?? false,
      // In Hapi v21, `validate.payload: true` and `validate.state: true` compile to `null`
      // ("anything allowed, no validation"), overriding any server-level routes.validate rules
      // without triggering Hapi's `payload.parse`/`state.parse` startup assertion.
      validate: {
        payload: true,
        state: true,
      },
      state: {
        parse: false,
      },
      payload: {
        parse: false,
        output: 'data',
        maxBytes: maxPayloadBytes,
        failAction: (_request, h, err) => {
          const statusCode = extractBoomStatusCode(err);
          if (statusCode === 413) {
            return sendProblem(
              h,
              413,
              'payload_too_large',
              'Webhook payload exceeds the maximum allowed size.',
            ).takeover();
          }
          return sendProblem(
            h,
            400,
            'invalid_payload',
            'Webhook payload is invalid.',
          ).takeover();
        },
      },
      ext: {
        onPreResponse: {
          method: (request, h) => {
            const response = request.response;
            if (isBoomLike(response)) {
              const statusCode = response.output.statusCode;
              if (statusCode === 413) {
                return sendProblem(
                  h,
                  413,
                  'payload_too_large',
                  'Webhook payload exceeds the maximum allowed size.',
                );
              }
              if (statusCode === 400) {
                return sendProblem(
                  h,
                  400,
                  'invalid_payload',
                  'Webhook payload is invalid.',
                );
              }
              if (statusCode >= 500) {
                return sendProblem(
                  h,
                  500,
                  'webhook_handler_failed',
                  'Webhook handler failed.',
                );
              }
            }
            return h.continue;
          },
        },
      },
    },
    handler: async (request, h) => {
      // 1. Check webhookSecret FIRST with an identical generic 401 invalid_signature so
      //    unconfigured services never expose a secret-presence oracle.
      if (typeof webhookSecret !== 'string' || webhookSecret.trim() === '') {
        return sendProblem(
          h,
          401,
          'invalid_signature',
          'Webhook signature verification failed.',
        );
      }

      // 2. Reject duplicate X-Webhook-Signature HTTP headers before Node's comma-joining can
      //    merge split `t=` and `v1=` headers into an apparently valid header value.
      if (hasDuplicateRawHeader(request.raw?.req?.rawHeaders, 'x-webhook-signature')) {
        return sendProblem(
          h,
          401,
          'invalid_signature',
          'Webhook signature verification failed.',
        );
      }

      // 3. Obtain exact raw bytes from Hapi's `parse: false, output: 'data'` payload.
      const rawPayload = request.payload;
      let rawBody: Buffer;
      if (Buffer.isBuffer(rawPayload)) {
        rawBody = rawPayload;
      } else if (rawPayload instanceof Uint8Array) {
        rawBody = Buffer.from(rawPayload.buffer, rawPayload.byteOffset, rawPayload.byteLength);
      } else if (rawPayload === null || rawPayload === undefined) {
        rawBody = Buffer.alloc(0);
      } else {
        return sendProblem(h, 400, 'invalid_payload', 'Webhook payload is invalid.');
      }

      if (rawBody.byteLength > maxPayloadBytes) {
        return sendProblem(
          h,
          413,
          'payload_too_large',
          'Webhook payload exceeds the maximum allowed size.',
        );
      }

      // 4. Verify X-Webhook-Signature over the exact raw bytes before JSON parsing.
      const signatureHeader = request.headers['x-webhook-signature'] as
        | string
        | string[]
        | undefined;

      let nowSeconds: number;
      if (typeof options.nowSeconds === 'function') {
        try {
          nowSeconds = options.nowSeconds();
        } catch {
          return sendProblem(
            h,
            401,
            'invalid_signature',
            'Webhook signature verification failed.',
          );
        }
      } else {
        nowSeconds = Math.floor(Date.now() / 1000);
      }

      try {
        assertValidWebhookSignature(rawBody, signatureHeader, webhookSecret, {
          toleranceSeconds,
          nowSeconds,
        });
      } catch (err) {
        if (err instanceof PaymosWebhookSignatureError && err.code === 'timestamp_out_of_range') {
          return sendProblem(
            h,
            401,
            'webhook_timestamp_expired',
            'Webhook timestamp is outside the allowed replay window.',
          );
        }
        return sendProblem(
          h,
          401,
          'invalid_signature',
          'Webhook signature verification failed.',
        );
      }

      // 5. Decode strict UTF-8, parse JSON object, and validate canonical Paymos envelope.
      let event: PaymosWebhookEvent<TData>;
      try {
        event = parseWebhookPayload<TData>(rawBody, { allowUnknownEventTypes });
      } catch {
        return sendProblem(h, 400, 'invalid_payload', 'Webhook payload is invalid.');
      }

      // 5b. Enforce strict boolean data.is_test parity BEFORE dedup acquisition and handler dispatch.
      if (expectedEnvironment !== null && !isEventEnvironmentValid(event, expectedEnvironment)) {
        return sendProblem(
          h,
          403,
          'environment_mismatch',
          'Webhook event environment (data.is_test) does not match the configured Paymos environment.',
        );
      }

      // 6. Deduplicate with in-flight concurrency protection.
      if (dedupStore !== null) {
        let acquisition: 'acquired' | 'in_flight' | 'processed';
        try {
          acquisition = await dedupStore.tryAcquire(event.event_id);
        } catch {
          return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
        }

        if (acquisition === 'processed') {
          return h.response({ received: true, duplicate: true }).code(200);
        }

        if (acquisition === 'in_flight') {
          return sendProblem(
            h,
            409,
            'webhook_event_in_flight',
            'Webhook event is already being processed.',
          );
        }

        if (acquisition !== 'acquired') {
          return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
        }
      }

      // 7. Execute merchant handler; release in-flight lock without marking processed on ANY
      //    non-2xx, Error/Boom, pass-through stream error, or aborted symbol outcome so Paymos retries succeed.
      let handlerResult: unknown;
      try {
        handlerResult = await options.onEvent(event, request, h);
      } catch {
        if (dedupStore !== null) {
          await releaseSafely(dedupStore, event.event_id);
        }
        return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
      }

      if (
        handlerResult instanceof Error ||
        isNativeError(handlerResult) ||
        isBoomLike(handlerResult)
      ) {
        if (dedupStore !== null) {
          await releaseSafely(dedupStore, event.event_id);
        }
        return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
      }

      if (typeof handlerResult === 'symbol' && handlerResult !== h.continue) {
        if (dedupStore !== null) {
          await releaseSafely(dedupStore, event.event_id);
        }
        return handlerResult;
      }

      const effectiveStatus = getEffectiveResponseStatusCode(handlerResult);
      if (effectiveStatus !== null && (effectiveStatus < 200 || effectiveStatus >= 300)) {
        if (dedupStore !== null) {
          await releaseSafely(dedupStore, event.event_id);
        }
        return handlerResult;
      }

      // Wrap plain/stream handler values with `h.response()` BEFORE marking processed so
      // invalid streams (e.g. objectMode Readable) fail safely and release the dedup lock.
      let finalResponse: unknown = handlerResult;
      if (
        handlerResult !== undefined &&
        typeof handlerResult !== 'symbol' &&
        !isHapiResponseObject(handlerResult)
      ) {
        try {
          finalResponse = h.response(handlerResult as ResponseValue);
        } catch {
          if (dedupStore !== null) {
            await releaseSafely(dedupStore, event.event_id);
          }
          return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
        }
      }

      if (dedupStore !== null) {
        try {
          await dedupStore.markProcessed(event.event_id);
        } catch {
          await releaseSafely(dedupStore, event.event_id);
          return sendProblem(h, 500, 'webhook_handler_failed', 'Webhook handler failed.');
        }
      }

      if (finalResponse !== undefined) {
        return finalResponse;
      }

      return h.response({ received: true }).code(200);
    },
  };
}

/**
 * Official hapi v21 plugin for Paymos (`@paymos/hapi`).
 *
 * Decorates both `server.paymos` and `request.paymos` with:
 * - `client`: primary `PaymosClient` (when `apiKey` & `apiSecret` are provided)
 * - `payoutClient`: isolated payout `PaymosClient` (when `payoutApiKey` & `payoutApiSecret` are provided)
 * - `verifyWebhook(rawBody, signatureHeader, options?)`
 * - `constructWebhookEvent(rawBody, signatureHeader, options?)`
 *
 * Optionally mounts a hardened raw-body webhook POST route when `options.webhookRoute` is configured.
 */
export const paymosHapiPlugin: Plugin<PaymosHapiPluginOptions> = {
  name: PLUGIN_NAME,
  version: PLUGIN_VERSION,
  multiple: false,
  requirements: {
    hapi: '>=21.0.0',
  },
  register(server: Server, rawOptions?: PaymosHapiPluginOptions): void {
    const options: PaymosHapiPluginOptions = rawOptions ?? {};
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new PaymosConfigurationError('@paymos/hapi plugin options must be an object.');
    }

    if (
      server.decorations.server.includes('paymos') ||
      server.decorations.request.includes('paymos')
    ) {
      throw new PaymosConfigurationError(
        '@paymos/hapi decoration "paymos" is already registered on this hapi server.',
      );
    }

    const hasApiKey = options.apiKey !== undefined && options.apiKey !== '';
    const hasApiSecret = options.apiSecret !== undefined && options.apiSecret !== '';
    if (hasApiKey !== hasApiSecret) {
      throw new PaymosConfigurationError(
        'Both apiKey and apiSecret must be provided together to initialize server.paymos.client.',
      );
    }

    const hasPayoutKey = options.payoutApiKey !== undefined && options.payoutApiKey !== '';
    const hasPayoutSecret = options.payoutApiSecret !== undefined && options.payoutApiSecret !== '';
    if (hasPayoutKey !== hasPayoutSecret) {
      throw new PaymosConfigurationError(
        'Both payoutApiKey and payoutApiSecret must be provided together to initialize server.paymos.payoutClient.',
      );
    }

    const defaultToleranceSeconds =
      options.webhookToleranceSeconds ?? PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    assertValidToleranceSeconds(defaultToleranceSeconds, 'webhookToleranceSeconds');

    const defaultMaxPayloadBytes =
      options.webhookMaxPayloadBytes ?? PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES;
    assertValidMaxPayloadBytes(defaultMaxPayloadBytes, 'webhookMaxPayloadBytes');

    const { configuredEnvironment: pluginConfiguredEnvironment } = resolveConsistentEnvironment(
      {
        environment: options.environment,
        apiKey: options.apiKey,
        apiSecret: options.apiSecret,
        payoutApiKey: options.payoutApiKey,
        payoutApiSecret: options.payoutApiSecret,
        webhookSecret: options.webhookSecret,
      },
      '@paymos/hapi',
    );

    const sharedClientConfig = {
      baseUrl: options.baseUrl,
      timeoutMs: options.timeoutMs,
      maxRetries: options.maxRetries,
      retry: options.retry,
      maxResponseBytes: options.maxResponseBytes,
      userAgent: options.userAgent,
      fetch: options.fetch,
      clock: options.clock,
      sleep: options.sleep,
    };

    const client =
      hasApiKey && hasApiSecret
        ? new PaymosClient({
            ...sharedClientConfig,
            apiKey: options.apiKey!,
            apiSecret: options.apiSecret!,
          })
        : undefined;

    const payoutClient =
      hasPayoutKey && hasPayoutSecret
        ? new PaymosClient({
            ...sharedClientConfig,
            apiKey: options.payoutApiKey!,
            apiSecret: options.payoutApiSecret!,
          })
        : undefined;

    const defaultWebhookSecret = options.webhookSecret;

    const verifyWebhook: PaymosHapiNamespace['verifyWebhook'] = (
      rawBody,
      signatureHeader,
      verifyOptions = {},
    ) => {
      const hasExplicitSecret = Object.prototype.hasOwnProperty.call(verifyOptions, 'secret');
      const secret = hasExplicitSecret ? verifyOptions.secret : defaultWebhookSecret;
      const toleranceSeconds = verifyOptions.toleranceSeconds ?? defaultToleranceSeconds;

      try {
        resolveConsistentEnvironment(
          {
            environment: verifyOptions.environment,
            inheritedEnvironment: pluginConfiguredEnvironment,
            webhookSecret: secret,
          },
          'verifyWebhook',
        );
      } catch {
        return false;
      }

      return verifyWebhookSignature(rawBody, signatureHeader, secret, {
        toleranceSeconds,
        nowSeconds: verifyOptions.nowSeconds,
      });
    };

    const constructEvent: PaymosHapiNamespace['constructWebhookEvent'] = <
      TData = Record<string, unknown>,
    >(
      rawBody: string | Buffer | Uint8Array,
      signatureHeader: string | string[] | undefined,
      constructOptions: ConstructPaymosWebhookEventOptions = {},
    ) => {
      const hasExplicitSecret = Object.prototype.hasOwnProperty.call(constructOptions, 'secret');
      const secret = hasExplicitSecret ? constructOptions.secret : defaultWebhookSecret;
      const toleranceSeconds = constructOptions.toleranceSeconds ?? defaultToleranceSeconds;

      const { expectedEnvironment } = resolveConsistentEnvironment(
        {
          environment: constructOptions.environment,
          inheritedEnvironment: pluginConfiguredEnvironment,
          webhookSecret: secret,
        },
        'constructWebhookEvent',
      );

      const event = constructWebhookEvent<TData>(rawBody, signatureHeader, secret, {
        toleranceSeconds,
        nowSeconds: constructOptions.nowSeconds,
        allowUnknownEventTypes: constructOptions.allowUnknownEventTypes,
      });

      if (expectedEnvironment !== null && !isEventEnvironmentValid(event, expectedEnvironment)) {
        const err = new PaymosConfigurationError(
          'environment_mismatch: Webhook event environment (data.is_test) does not match the configured Paymos environment.',
        );
        Object.assign(err, { code: 'environment_mismatch', statusCode: 403 });
        throw err;
      }

      return event;
    };

    let webhookRoutePath: string | undefined;
    let builtWebhookRoute: ServerRoute | undefined;

    if (options.webhookRoute !== undefined) {
      if (
        options.webhookRoute === null ||
        typeof options.webhookRoute !== 'object' ||
        Array.isArray(options.webhookRoute)
      ) {
        throw new PaymosConfigurationError('webhookRoute must be an options object.');
      }

      const routeConfig = options.webhookRoute;
      const hasExplicitRouteSecret = Object.prototype.hasOwnProperty.call(
        routeConfig,
        'webhookSecret',
      );
      const routeWebhookSecret = hasExplicitRouteSecret
        ? routeConfig.webhookSecret
        : defaultWebhookSecret;

      resolveConsistentEnvironment(
        {
          environment: routeConfig.environment,
          apiKey: routeConfig.apiKey,
          inheritedEnvironment: pluginConfiguredEnvironment,
          webhookSecret: routeWebhookSecret,
        },
        'webhookRoute',
      );

      const mergedRouteOptions: PaymosWebhookRouteOptions = {
        ...routeConfig,
        webhookSecret: routeWebhookSecret,
        environment:
          routeConfig.environment ??
          (pluginConfiguredEnvironment ?? undefined),
        toleranceSeconds: routeConfig.toleranceSeconds ?? defaultToleranceSeconds,
        maxPayloadBytes: routeConfig.maxPayloadBytes ?? defaultMaxPayloadBytes,
      };
      builtWebhookRoute = createPaymosWebhookRoute(mergedRouteOptions);
      webhookRoutePath = joinRoutePrefix(
        server.realm?.modifiers?.route?.prefix,
        builtWebhookRoute.path,
      );
    }

    const namespace: PaymosHapiNamespace = Object.freeze({
      client,
      payoutClient,
      verifyWebhook,
      constructWebhookEvent: constructEvent,
      webhookRoutePath,
      toJSON() {
        return {
          plugin: PLUGIN_NAME,
          version: PLUGIN_VERSION,
          hasClient: client !== undefined,
          hasPayoutClient: payoutClient !== undefined,
          hasWebhookSecret:
            typeof defaultWebhookSecret === 'string' && defaultWebhookSecret.trim() !== '',
          webhookRoutePath,
        };
      },
      [CUSTOM_INSPECT_SYMBOL]() {
        return {
          plugin: PLUGIN_NAME,
          version: PLUGIN_VERSION,
          hasClient: client !== undefined,
          hasPayoutClient: payoutClient !== undefined,
          hasWebhookSecret:
            typeof defaultWebhookSecret === 'string' && defaultWebhookSecret.trim() !== '',
          webhookRoutePath,
        };
      },
    });

    // Register the webhook route BEFORE decorating server/request so a route conflict
    // leaves zero dangling decorations on the server instance.
    if (builtWebhookRoute !== undefined) {
      server.route(builtWebhookRoute);
    }

    server.decorate('server', 'paymos', namespace);
    server.decorate('request', 'paymos', namespace);
  },
};

export default paymosHapiPlugin;

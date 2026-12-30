import { createHmac } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { inspect } from 'node:util';
import vm from 'node:vm';
import Hapi from '@hapi/hapi';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  InMemoryDedupStore,
  PaymosConfigurationError,
  createPaymosWebhookRoute,
  paymosHapiPlugin,
  type PaymosWebhookEvent,
} from '../src/index.js';

const WEBHOOK_SECRET = 'whsec_hapi_test_secret_12345';
const FIXED_NOW = 1700000000;

function signWebhook(rawBody: string | Buffer, secret = WEBHOOK_SECRET, timestamp = FIXED_NOW): string {
  const sig = createHmac('sha256', secret)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

function makeEventBody(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    event_id: 'evt_hapi_1',
    event_type: 'invoice.paid',
    version: 1,
    occurred_at: FIXED_NOW,
    data: { invoice_id: 'inv_1', status: 'paid', is_final: true },
    ...overrides,
  });
}

function expectProblemResponse(
  res: Hapi.ServerInjectResponse,
  expected: { status: number; title: string; code: string; detail?: string },
): Record<string, unknown> {
  expect(res.statusCode).toBe(expected.status);
  expect(res.headers['content-type']).toBe('application/problem+json; charset=utf-8');
  expect(res.headers['x-content-type-options']).toBe('nosniff');
  expect(res.headers['cache-control']).toBe('no-store');

  const body = JSON.parse(res.payload) as Record<string, unknown>;
  expect('error' in body).toBe(false);
  expect(body.type).toBe(`https://paymos.io/docs/errors/codes#${expected.code}`);
  expect(body.title).toBe(expected.title);
  expect(body.status).toBe(expected.status);
  expect(body.code).toBe(expected.code);
  if (expected.detail !== undefined) {
    expect(body.detail).toBe(expected.detail);
  }
  return body;
}

const serversToStop: Hapi.Server[] = [];
const httpClosers: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (serversToStop.length > 0) {
    const server = serversToStop.pop()!;
    await server.stop();
  }
  while (httpClosers.length > 0) {
    const close = httpClosers.pop()!;
    await close();
  }
});

function createHapiServer(): Hapi.Server {
  const server = Hapi.server({ port: 0, host: '127.0.0.1' });
  serversToStop.push(server);
  return server;
}

describe('@paymos/hapi plugin registration & decorations', () => {
  it('decorates server.paymos and request.paymos and preserves sibling JSON routes', async () => {
    const server = createHapiServer();

    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        apiKey: 'pk_test_hapi_payment',
        apiSecret: 'sk_test_hapi_payment_secret',
        payoutApiKey: 'rk_test_hapi_payout',
        payoutApiSecret: 'sk_test_hapi_payout_secret',
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent: () => ({ ok: true }),
        },
      },
    });

    server.route({
      method: 'POST',
      path: '/orders',
      handler: (request) => {
        const body = request.payload as { orderId: string };
        return {
          orderId: body.orderId,
          hasClient: Boolean(request.paymos.client),
          hasPayoutClient: Boolean(request.paymos.payoutClient),
          sameNamespace: request.paymos === server.paymos,
          webhookPath: request.paymos.webhookRoutePath,
        };
      },
    });

    expect(server.paymos.client).toBeDefined();
    expect(server.paymos.payoutClient).toBeDefined();
    expect(server.paymos.client).not.toBe(server.paymos.payoutClient);

    // Ensure inspecting server.paymos never exposes secrets.
    const inspected = inspect(server.paymos) + JSON.stringify(server.paymos);
    expect(inspected).not.toContain('pk_test_hapi_payment');
    expect(inspected).not.toContain('sk_test_hapi_payment_secret');
    expect(inspected).not.toContain('rk_test_hapi_payout');
    expect(inspected).not.toContain('sk_test_hapi_payout_secret');
    expect(inspected).not.toContain(WEBHOOK_SECRET);

    const res = await server.inject({
      method: 'POST',
      url: '/orders',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ orderId: 'ord_99' }),
    });
    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.payload)).toEqual({
      orderId: 'ord_99',
      hasClient: true,
      hasPayoutClient: true,
      sameNamespace: true,
      webhookPath: '/webhooks/paymos',
    });
  });

  it('isolates payment client and payout client credentials over loopback HTTP', async () => {
    const seenAuthHeaders: string[] = [];
    const upstream = createServer((req, res) => {
      seenAuthHeaders.push(req.headers.authorization ?? '');
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(req.url === '/v1/balances' ? [] : { server_time: FIXED_NOW }));
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
    httpClosers.push(
      () => new Promise<void>((resolve, reject) => upstream.close((e) => (e ? reject(e) : resolve()))),
    );
    const baseUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;

    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        apiKey: 'pk_test_payment_only',
        apiSecret: 'sk_test_payment_secret',
        payoutApiKey: 'rk_test_payout_only',
        payoutApiSecret: 'sk_test_payout_secret',
        baseUrl,
      },
    });

    await server.paymos.client!.system.time();
    await server.paymos.payoutClient!.balances.get();

    expect(seenAuthHeaders[0]).toMatch(/^HMAC-SHA256 pk_test_payment_only:/);
    expect(seenAuthHeaders[1]).toMatch(/^HMAC-SHA256 rk_test_payout_only:/);
  });

  it('prevents duplicate registration by default and supports Hapi { once: true }', async () => {
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: { webhookSecret: WEBHOOK_SECRET },
    });

    await expect(
      server.register({
        plugin: paymosHapiPlugin,
        options: { webhookSecret: WEBHOOK_SECRET },
      }),
    ).rejects.toThrow(/already registered/i);

    // Hapi idiomatic idempotent re-registration with { once: true } succeeds cleanly.
    const server2 = createHapiServer();
    await server2.register(paymosHapiPlugin, { once: true });
    await server2.register(paymosHapiPlugin, { once: true });
    expect(server2.paymos.client).toBeUndefined();
  });

  it('supports webhook-only mode without API keys and rejects partial credential pairs', async () => {
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: { webhookSecret: WEBHOOK_SECRET },
    });

    expect(server.paymos.client).toBeUndefined();
    expect(server.paymos.payoutClient).toBeUndefined();

    const body = makeEventBody();
    const header = signWebhook(body);
    expect(server.paymos.verifyWebhook(body, header, { nowSeconds: FIXED_NOW })).toBe(true);
    expect(
      server.paymos.constructWebhookEvent(body, header, { nowSeconds: FIXED_NOW }).event_id,
    ).toBe('evt_hapi_1');

    const badServer1 = createHapiServer();
    await expect(
      badServer1.register({
        plugin: paymosHapiPlugin,
        options: { apiKey: 'pk_test_only' },
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    const badServer2 = createHapiServer();
    await expect(
      badServer2.register({
        plugin: paymosHapiPlugin,
        options: { payoutApiKey: 'rk_test_only' },
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    const badServer3 = createHapiServer();
    await expect(
      badServer3.register({
        plugin: paymosHapiPlugin,
        options: {
          webhookSecret: WEBHOOK_SECRET,
          webhookRoute: null as unknown as never,
        },
      }),
    ).rejects.toThrow(PaymosConfigurationError);
  });

  it('computes server.paymos.webhookRoutePath including route prefix when registered with routes.prefix', async () => {
    const server = createHapiServer();
    await server.register(
      {
        plugin: paymosHapiPlugin,
        options: {
          webhookSecret: WEBHOOK_SECRET,
          webhookRoute: {
            path: '/webhooks/paymos',
            nowSeconds: () => FIXED_NOW,
            onEvent: () => ({ prefixed: true }),
          },
        },
      },
      { routes: { prefix: '/api/v2' } },
    );

    expect(server.paymos.webhookRoutePath).toBe('/api/v2/webhooks/paymos');

    const body = makeEventBody({ event_id: 'evt_prefixed_1' });
    const res = await server.inject({
      method: 'POST',
      url: '/api/v2/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });
    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.payload)).toEqual({ prefixed: true });

    // L1: Exact Hapi v21 parity when prefix ends with '/' and webhookRoute.path === '/'.
    const trailingServer = createHapiServer();
    await trailingServer.register(
      {
        plugin: paymosHapiPlugin,
        options: {
          webhookSecret: WEBHOOK_SECRET,
          webhookRoute: {
            path: '/',
            nowSeconds: () => FIXED_NOW,
            onEvent: () => ({ trailingSlash: true }),
          },
        },
      },
      { routes: { prefix: '/api/v2/' } },
    );

    expect(trailingServer.paymos.webhookRoutePath).toBe('/api/v2/');
    const trailingBody = makeEventBody({ event_id: 'evt_prefixed_slash' });
    const trailingRes = await trailingServer.inject({
      method: 'POST',
      url: '/api/v2/',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(trailingBody),
      },
      payload: trailingBody,
    });
    expect(trailingRes.statusCode).toBe(200);
    expect(JSON.parse(trailingRes.payload)).toEqual({ trailingSlash: true });
  });

  it('leaves zero dangling server or request decorations when webhook route registration conflicts (L3)', async () => {
    const server = createHapiServer();
    server.route({
      method: 'POST',
      path: '/webhooks/conflict',
      handler: () => ({ existing: true }),
    });

    await expect(
      server.register({
        plugin: paymosHapiPlugin,
        options: {
          webhookSecret: WEBHOOK_SECRET,
          webhookRoute: {
            path: '/webhooks/conflict',
            onEvent: () => ({ received: true }),
          },
        },
      }),
    ).rejects.toThrow();

    expect(server.decorations.server.includes('paymos')).toBe(false);
    expect(server.decorations.request.includes('paymos')).toBe(false);
  });
});

describe('@paymos/hapi hardened raw-body webhook route', () => {
  it('preserves exact raw UTF-8 and whitespace bytes without JSON-parsing mutation', async () => {
    const received: PaymosWebhookEvent[] = [];
    const server = createHapiServer();

    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent: (event, request) => {
            expect(Buffer.isBuffer(request.payload)).toBe(true);
            received.push(event);
          },
        },
      },
    });

    // Deliberately pretty-printed JSON with multi-byte UTF-8 characters and trailing newline.
    const rawUtf8Payload =
      '{\n  "event_id":  "evt_utf8_raw",\n  "event_type": "invoice.paid",\n  "version": 1,\n  "occurred_at": 1700000000,\n  "data": { "memo": "café — 日本語 — 🚀", "amount": "10.50" }\n}\n';
    const rawBuffer = Buffer.from(rawUtf8Payload, 'utf8');

    const res = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'x-webhook-signature': signWebhook(rawBuffer),
      },
      payload: rawBuffer,
    });

    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.payload)).toEqual({ received: true });
    expect(received).toHaveLength(1);
    expect(received[0]?.event_id).toBe('evt_utf8_raw');
    expect((received[0]?.data as Record<string, unknown>).memo).toBe('café — 日本語 — 🚀');
  });

  it('supports dual-v1 secret rotation and rejects tampered bodies or bad signatures with 401 RFC 9457', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const body = makeEventBody({ event_id: 'evt_rot_1' });
    const validSig = createHmac('sha256', WEBHOOK_SECRET)
      .update(`${FIXED_NOW}.${body}`)
      .digest('hex');
    const oldSig = 'f'.repeat(64);

    // Dual-v1 rotation accepted.
    const okRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': `t=${FIXED_NOW},v1=${oldSig},v1=${validSig}`,
      },
      payload: body,
    });
    expect(okRes.statusCode).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(1);

    // Tampered body rejected.
    const tamperedBody = body.replace('evt_rot_1', 'evt_rot_2');
    const tamperedRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': `t=${FIXED_NOW},v1=${validSig}`,
      },
      payload: tamperedBody,
    });
    expectProblemResponse(tamperedRes, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });

    // Missing header rejected.
    const missingRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: { 'content-type': 'application/json' },
      payload: body,
    });
    expectProblemResponse(missingRes, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    });

    expect(onEvent).toHaveBeenCalledTimes(1);
  });

  it('fails closed with zero secret-presence oracle when webhookSecret is unconfigured', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const body = makeEventBody();
    const freshRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body, 'whsec_anything', FIXED_NOW),
      },
      payload: body,
    });
    const staleRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body, 'whsec_anything', FIXED_NOW - 9999),
      },
      payload: body,
    });
    const missingRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: { 'content-type': 'application/json' },
      payload: body,
    });

    for (const res of [freshRes, staleRes, missingRes]) {
      expectProblemResponse(res, {
        status: 401,
        title: 'Unauthorized',
        code: 'invalid_signature',
        detail: 'Webhook signature verification failed.',
      });
      expect(res.payload).not.toMatch(/secret|configured|missing/i);
    }
    expect(freshRes.payload).toBe(staleRes.payload);
    expect(freshRes.payload).toBe(missingRes.payload);
    expect(onEvent).not.toHaveBeenCalled();
  });

  it('returns 401 webhook_timestamp_expired for stale or far-future timestamps', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookToleranceSeconds: 300,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const body = makeEventBody();
    for (const ts of [FIXED_NOW - 301, FIXED_NOW + 301]) {
      const res = await server.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': signWebhook(body, WEBHOOK_SECRET, ts),
        },
        payload: body,
      });
      expectProblemResponse(res, {
        status: 401,
        title: 'Unauthorized',
        code: 'webhook_timestamp_expired',
        detail: 'Webhook timestamp is outside the allowed replay window.',
      });
    }

    expect(onEvent).not.toHaveBeenCalled();
  });

  it('returns 413 payload_too_large RFC 9457 when payload exceeds webhookMaxPayloadBytes', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookMaxPayloadBytes: 256,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const oversized = JSON.stringify({
      event_id: 'evt_big',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: FIXED_NOW,
      data: { pad: 'X'.repeat(512) },
    });

    const res = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(oversized),
      },
      payload: oversized,
    });

    expectProblemResponse(res, {
      status: 413,
      title: 'Payload Too Large',
      code: 'payload_too_large',
      detail: 'Webhook payload exceeds the maximum allowed size.',
    });
    expect(onEvent).not.toHaveBeenCalled();

    // Also verify over a real loopback HTTP socket (live Hapi server.start() + fetch).
    await server.start();
    const liveRes = await fetch(`${server.info.uri}/webhooks/paymos`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(oversized),
      },
      body: oversized,
    });
    expect(liveRes.status).toBe(413);
    expect(liveRes.headers.get('content-type')).toBe('application/problem+json; charset=utf-8');
    expect(liveRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(liveRes.headers.get('cache-control')).toBe('no-store');
    const liveBody = (await liveRes.json()) as Record<string, unknown>;
    expect(liveBody.code).toBe('payload_too_large');
    expect(liveBody.type).toBe('https://paymos.io/docs/errors/codes#payload_too_large');
    expect(onEvent).not.toHaveBeenCalled();
  });

  it('returns 400 invalid_payload RFC 9457 for malformed JSON, invalid UTF-8, bad envelope, or prototype keys', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const badPayloads: Array<string | Buffer> = [
      '{not-json',
      '[]',
      'null',
      '"primitive"',
      Buffer.from([0xff, 0xfe, 0x00]),
      JSON.stringify({ event_id: '', event_type: 'invoice.paid', version: 1, occurred_at: 1, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'toString', version: 1, occurred_at: 1, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'constructor', version: 1, occurred_at: 1, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'unknown.event', version: 1, occurred_at: 1, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'invoice.paid', version: 0, occurred_at: 1, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'invoice.paid', version: 1, occurred_at: -5, data: {} }),
      JSON.stringify({ event_id: 'evt_1', event_type: 'invoice.paid', version: 1, occurred_at: 1, data: [] }),
    ];

    for (const payload of badPayloads) {
      const res = await server.inject({
        method: 'POST',
        url: '/webhooks/paymos',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': signWebhook(payload),
        },
        payload,
      });

      expectProblemResponse(res, {
        status: 400,
        title: 'Bad Request',
        code: 'invalid_payload',
        detail: 'Webhook payload is invalid.',
      });
    }

    expect(onEvent).not.toHaveBeenCalled();
  });

  it('returns 500 webhook_handler_failed RFC 9457 with ZERO err.message leakage when onEvent throws', async () => {
    const secretCanary = 'db password leaked: postgres://admin:s3cr3t@10.0.0.1/prod';
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent: async () => {
            throw new Error(secretCanary);
          },
        },
      },
    });

    const body = makeEventBody({ event_id: 'evt_err_1' });
    const res = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });

    expectProblemResponse(res, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(res.payload).not.toContain('db password leaked');
    expect(res.payload).not.toContain('postgres://');
    expect(res.payload).not.toContain('s3cr3t');
    expect(res.payload).not.toContain(WEBHOOK_SECRET);
  });

  it('prevents concurrent duplicate delivery races and allows retries after failed onEvent', async () => {
    let releaseFirst!: () => void;
    let calls = 0;

    const dedupStore = new InMemoryDedupStore();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          dedupStore,
          nowSeconds: () => FIXED_NOW,
          onEvent: async (event) => {
            calls += 1;
            if (event.event_id === 'evt_race') {
              await new Promise<void>((resolve) => {
                releaseFirst = resolve;
              });
            } else if (event.event_id === 'evt_retry_after_fail' && calls === 2) {
              throw new Error('transient db timeout');
            }
          },
        },
      },
    });

    // 1. Concurrent duplicate deliveries for evt_race: only ONE invokes onEvent.
    const raceBody = makeEventBody({ event_id: 'evt_race' });
    const raceHeaders = {
      'content-type': 'application/json',
      'x-webhook-signature': signWebhook(raceBody),
    };

    const firstPromise = server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: raceHeaders,
      payload: raceBody,
    });

    // Wait a microtask tick so first delivery enters onEvent.
    await new Promise((resolve) => setTimeout(resolve, 15));
    expect(dedupStore.inFlightCount).toBe(1);

    const secondRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: raceHeaders,
      payload: raceBody,
    });
    expectProblemResponse(secondRes, {
      status: 409,
      title: 'Conflict',
      code: 'webhook_event_in_flight',
      detail: 'Webhook event is already being processed.',
    });
    expect(calls).toBe(1);

    releaseFirst();
    const firstRes = await firstPromise;
    expect(firstRes.statusCode).toBe(200);
    expect(JSON.parse(firstRes.payload)).toEqual({ received: true });
    expect(dedupStore.inFlightCount).toBe(0);
    expect(dedupStore.processedCount).toBe(1);

    // Subsequent duplicate after completion returns 200 duplicate without invoking onEvent.
    const thirdRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: raceHeaders,
      payload: raceBody,
    });
    expect(thirdRes.statusCode).toBe(200);
    expect(JSON.parse(thirdRes.payload)).toEqual({ received: true, duplicate: true });
    expect(calls).toBe(1);

    // 2. Failed onEvent releases inFlight WITHOUT marking processed so Paymos retry succeeds.
    const failBody = makeEventBody({ event_id: 'evt_retry_after_fail' });
    const failHeaders = {
      'content-type': 'application/json',
      'x-webhook-signature': signWebhook(failBody),
    };

    const failedRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: failHeaders,
      payload: failBody,
    });
    expectProblemResponse(failedRes, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(failedRes.payload).not.toContain('transient db timeout');
    expect(dedupStore.inFlightCount).toBe(0);

    const retryRes = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: failHeaders,
      payload: failBody,
    });
    expect(retryRes.statusCode).toBe(200);
    expect(JSON.parse(retryRes.payload)).toEqual({ received: true });
    expect(calls).toBe(3);
  });

  it('respects webhookRoute auth default (false) vs explicit auth strategy and supports standalone route mounting', async () => {
    const server = createHapiServer();

    server.auth.scheme('custom-token', () => ({
      authenticate: (request, h) => {
        if (request.headers['x-internal-token'] === 'allow') {
          return h.authenticated({ credentials: { app: 'gateway' } });
        }
        const unauthorized = Object.assign(new Error('Unauthorized'), {
          isBoom: true,
          output: {
            statusCode: 401,
            payload: { statusCode: 401, error: 'Unauthorized', message: 'Unauthorized' },
            headers: {},
          },
        });
        return h.unauthenticated(unauthorized);
      },
    }));
    server.auth.strategy('internal', 'custom-token');
    server.auth.default('internal');

    // Plugin webhookRoute defaults to auth: false so Paymos HMAC deliveries bypass server default auth.
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/public-hmac',
          nowSeconds: () => FIXED_NOW,
          onEvent: () => ({ ok: 'public' }),
        },
      },
    });

    // Standalone route explicitly requiring the 'internal' auth strategy.
    server.route(
      createPaymosWebhookRoute({
        path: '/webhooks/protected',
        webhookSecret: WEBHOOK_SECRET,
        auth: 'internal',
        nowSeconds: () => FIXED_NOW,
        onEvent: () => ({ ok: 'protected' }),
      }),
    );

    const body1 = makeEventBody({ event_id: 'evt_auth_1' });
    const publicRes = await server.inject({
      method: 'POST',
      url: '/webhooks/public-hmac',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body1),
      },
      payload: body1,
    });
    expect(publicRes.statusCode).toBe(200);
    expect(JSON.parse(publicRes.payload)).toEqual({ ok: 'public' });

    const body2 = makeEventBody({ event_id: 'evt_auth_2' });
    const blockedRes = await server.inject({
      method: 'POST',
      url: '/webhooks/protected',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body2),
      },
      payload: body2,
    });
    expect(blockedRes.statusCode).toBe(401);

    const allowedRes = await server.inject({
      method: 'POST',
      url: '/webhooks/protected',
      headers: {
        'content-type': 'application/json',
        'x-internal-token': 'allow',
        'x-webhook-signature': signWebhook(body2),
      },
      payload: body2,
    });
    expect(allowedRes.statusCode).toBe(200);
    expect(JSON.parse(allowedRes.payload)).toEqual({ ok: 'protected' });
  });

  it('releases dedup lock (never marks processed) when onEvent returns Error, non-2xx ResponseObject, h.close, or h.abandon', async () => {
    const dedupStore = new InMemoryDedupStore();
    const attempts = new Map<string, number>();

    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          dedupStore,
          nowSeconds: () => FIXED_NOW,
          onEvent: (event, request, h) => {
            const count = (attempts.get(event.event_id) ?? 0) + 1;
            attempts.set(event.event_id, count);

            if (count === 1) {
              if (event.event_id === 'evt_ret_error') {
                return new Error('db fail secret_return_canary');
              }
              if (event.event_id === 'evt_ret_503') {
                return h.response({ retry: true }).code(503);
              }
              if (event.event_id === 'evt_ret_close') {
                return h.close;
              }
              if (event.event_id === 'evt_ret_abandon') {
                request.raw.res.statusCode = 502;
                request.raw.res.end('abandoned');
                return h.abandon;
              }
            }

            return h.response({ received: true, attempt: count }).code(200);
          },
        },
      },
    });

    // 1) Returning a plain Error -> 500 RFC 9457 with zero leakage + retry succeeds.
    const errBody = makeEventBody({ event_id: 'evt_ret_error' });
    const errRes1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(errBody),
      },
      payload: errBody,
    });
    expectProblemResponse(errRes1, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(errRes1.payload).not.toContain('secret_return_canary');
    expect(errRes1.payload).not.toContain('db fail');
    expect(dedupStore.inFlightCount).toBe(0);

    const errRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(errBody),
      },
      payload: errBody,
    });
    expect(errRes2.statusCode).toBe(200);
    expect(JSON.parse(errRes2.payload)).toEqual({ received: true, attempt: 2 });

    // 2) Returning a non-2xx Hapi ResponseObject (503) -> retry succeeds.
    const retryBody = makeEventBody({ event_id: 'evt_ret_503' });
    const retryRes1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(retryBody),
      },
      payload: retryBody,
    });
    expect(retryRes1.statusCode).toBe(503);
    expect(dedupStore.inFlightCount).toBe(0);

    const retryRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(retryBody),
      },
      payload: retryBody,
    });
    expect(retryRes2.statusCode).toBe(200);
    expect(JSON.parse(retryRes2.payload)).toEqual({ received: true, attempt: 2 });

    // 3) Returning h.close -> releases lock + retry succeeds.
    const closeBody = makeEventBody({ event_id: 'evt_ret_close' });
    await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(closeBody),
      },
      payload: closeBody,
    });
    expect(dedupStore.inFlightCount).toBe(0);

    const closeRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(closeBody),
      },
      payload: closeBody,
    });
    expect(closeRes2.statusCode).toBe(200);
    expect(JSON.parse(closeRes2.payload)).toEqual({ received: true, attempt: 2 });

    // 4) Returning h.abandon -> releases lock + retry succeeds over live HTTP.
    await server.start();
    const abandonBody = makeEventBody({ event_id: 'evt_ret_abandon' });
    const abandonRes1 = await fetch(`${server.info.uri}/webhooks/paymos`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(abandonBody),
      },
      body: abandonBody,
    });
    expect(abandonRes1.status).toBe(502);
    expect(dedupStore.inFlightCount).toBe(0);

    const abandonRes2 = await fetch(`${server.info.uri}/webhooks/paymos`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(abandonBody),
      },
      body: abandonBody,
    });
    expect(abandonRes2.status).toBe(200);
    expect(await abandonRes2.json()).toEqual({ received: true, attempt: 2 });
  });

  it('releases dedup lock on pass-through non-2xx streams, custom abort symbols, and cross-realm Errors (M2)', async () => {
    const dedupStore = new InMemoryDedupStore();
    const attempts = new Map<string, number>();

    function makeStatusStream(statusCode: number, text: string): Readable {
      const stream = Readable.from([Buffer.from(text, 'utf8')], { objectMode: false });
      Object.assign(stream, {
        statusCode,
        headers: { 'content-type': 'text/plain' },
      });
      return stream;
    }

    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          dedupStore,
          nowSeconds: () => FIXED_NOW,
          onEvent: (event, request, h) => {
            const count = (attempts.get(event.event_id) ?? 0) + 1;
            attempts.set(event.event_id, count);

            if (count === 1) {
              if (event.event_id === 'evt_stream_wrapped_503') {
                return h.response(makeStatusStream(503, 'wrapped upstream 503'));
              }
              if (event.event_id === 'evt_stream_raw_503') {
                return makeStatusStream(503, 'raw upstream 503');
              }
              if (event.event_id === 'evt_custom_symbol') {
                request.raw.res.statusCode = 503;
                request.raw.res.end('custom-symbol-abort');
                return Symbol('abort');
              }
              if (event.event_id === 'evt_cross_realm_err') {
                return vm.runInNewContext('new Error("cross-realm secret_db_token")');
              }
            }

            return h.response({ received: true, attempt: count }).code(200);
          },
        },
      },
    });
    await server.start();

    // 1) h.response(passThroughStream503) -> 503 + retry succeeds.
    const wrappedBody = makeEventBody({ event_id: 'evt_stream_wrapped_503' });
    const wrappedRes1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(wrappedBody),
      },
      payload: wrappedBody,
    });
    expect(wrappedRes1.statusCode).toBe(503);
    expect(dedupStore.inFlightCount).toBe(0);

    const wrappedRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(wrappedBody),
      },
      payload: wrappedBody,
    });
    expect(wrappedRes2.statusCode).toBe(200);
    expect(JSON.parse(wrappedRes2.payload)).toEqual({ received: true, attempt: 2 });

    // 2) Raw passThroughStream503 -> 503 + retry succeeds.
    const rawStreamBody = makeEventBody({ event_id: 'evt_stream_raw_503' });
    const rawStreamRes1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(rawStreamBody),
      },
      payload: rawStreamBody,
    });
    expect(rawStreamRes1.statusCode).toBe(503);
    expect(dedupStore.inFlightCount).toBe(0);

    const rawStreamRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(rawStreamBody),
      },
      payload: rawStreamBody,
    });
    expect(rawStreamRes2.statusCode).toBe(200);
    expect(JSON.parse(rawStreamRes2.payload)).toEqual({ received: true, attempt: 2 });

    // 3) Custom non-h.continue Symbol('abort') -> releases lock + retry succeeds over live HTTP.
    const symBody = makeEventBody({ event_id: 'evt_custom_symbol' });
    const symRes1 = await fetch(`${server.info.uri}/webhooks/paymos`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(symBody),
      },
      body: symBody,
    });
    expect(symRes1.status).toBe(503);
    expect(dedupStore.inFlightCount).toBe(0);

    const symRes2 = await fetch(`${server.info.uri}/webhooks/paymos`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(symBody),
      },
      body: symBody,
    });
    expect(symRes2.status).toBe(200);
    expect(await symRes2.json()).toEqual({ received: true, attempt: 2 });

    // 4) Cross-realm Error (vm.runInNewContext) -> 500 RFC 9457 with zero leakage + retry succeeds.
    const vmBody = makeEventBody({ event_id: 'evt_cross_realm_err' });
    const vmRes1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(vmBody),
      },
      payload: vmBody,
    });
    expectProblemResponse(vmRes1, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(vmRes1.payload).not.toContain('secret_db_token');
    expect(dedupStore.inFlightCount).toBe(0);

    const vmRes2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(vmBody),
      },
      payload: vmBody,
    });
    expect(vmRes2.statusCode).toBe(200);
    expect(JSON.parse(vmRes2.payload)).toEqual({ received: true, attempt: 2 });
  });

  it('releases dedup lock and returns 500 RFC 9457 when onEvent returns an invalid objectMode Readable stream (R3 L2)', async () => {
    const dedupStore = new InMemoryDedupStore();
    let calls = 0;
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          dedupStore,
          nowSeconds: () => FIXED_NOW,
          onEvent: () => {
            calls += 1;
            if (calls === 1) {
              // Default Readable.from creates an objectMode stream which Hapi's h.response() rejects.
              return Readable.from(['invalid-object-mode-chunk']);
            }
            return { received: true, attempt: calls };
          },
        },
      },
    });

    const body = makeEventBody({ event_id: 'evt_obj_mode_stream' });
    const res1 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });
    expectProblemResponse(res1, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(res1.payload).not.toContain('object mode');
    expect(dedupStore.inFlightCount).toBe(0);
    expect(dedupStore.processedCount).toBe(0);

    const res2 = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });
    expect(res2.statusCode).toBe(200);
    expect(JSON.parse(res2.payload)).toEqual({ received: true, attempt: 2 });
    expect(calls).toBe(2);
  });

  it('fails closed with 500 webhook_handler_failed when custom dedupStore.tryAcquire returns an unexpected value (L4)', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          dedupStore: {
            tryAcquire: () => 'unexpected_state' as never,
            markProcessed: () => {},
            release: () => {},
          },
          onEvent,
        },
      },
    });

    const body = makeEventBody({ event_id: 'evt_bad_dedup_state' });
    const res = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });
    expectProblemResponse(res, {
      status: 500,
      title: 'Internal Server Error',
      code: 'webhook_handler_failed',
      detail: 'Webhook handler failed.',
    });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it('works cleanly when host server configures server-level payload/state validators and receives malformed Cookie header', async () => {
    const server = Hapi.server({
      port: 0,
      host: '127.0.0.1',
      routes: {
        validate: {
          payload: async () => {
            throw new Error('server-level payload validator must not run on raw webhook route');
          },
          state: async () => {
            throw new Error('server-level state validator must not run on raw webhook route');
          },
        },
      },
    });
    serversToStop.push(server);

    const onEvent = vi.fn();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    const body = makeEventBody({ event_id: 'evt_cookie_validate' });
    const res = await server.inject({
      method: 'POST',
      url: '/webhooks/paymos',
      headers: {
        'content-type': 'application/json',
        cookie: 'broken="unterminated; bad=val with spaces',
        'x-webhook-signature': signWebhook(body),
      },
      payload: body,
    });

    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.payload)).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(1);
  });

  it('rejects duplicate X-Webhook-Signature HTTP headers instead of merging split t= and v1= headers', async () => {
    const onEvent = vi.fn();
    const server = createHapiServer();
    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        webhookSecret: WEBHOOK_SECRET,
        webhookRoute: {
          path: '/webhooks/paymos',
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });
    await server.start();

    const body = makeEventBody({ event_id: 'evt_dup_sig_header' });
    const validSig = createHmac('sha256', WEBHOOK_SECRET)
      .update(`${FIXED_NOW}.${body}`)
      .digest('hex');

    // Send two separate X-Webhook-Signature HTTP headers over a real TCP socket.
    // Node's HTTP parser comma-joins them into `t=..., v1=...` on req.headers,
    // so only rawHeaders inspection catches and rejects this split-header attempt.
    const result = await new Promise<{ statusCode: number; headers: Record<string, unknown>; body: string }>(
      (resolve, reject) => {
        const req = httpRequest(
          {
            hostname: '127.0.0.1',
            port: server.info.port,
            path: '/webhooks/paymos',
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(body),
              'X-Webhook-Signature': [`t=${FIXED_NOW}`, `v1=${validSig}`],
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => {
              resolve({
                statusCode: res.statusCode ?? 0,
                headers: res.headers as Record<string, unknown>,
                body: Buffer.concat(chunks).toString('utf8'),
              });
            });
          },
        );
        req.on('error', reject);
        req.end(body);
      },
    );

    expect(result.statusCode).toBe(401);
    expect(result.headers['content-type']).toBe('application/problem+json; charset=utf-8');
    expect(result.headers['x-content-type-options']).toBe('nosniff');
    expect(result.headers['cache-control']).toBe('no-store');
    const parsed = JSON.parse(result.body) as Record<string, unknown>;
    expect(parsed.code).toBe('invalid_signature');
    expect(onEvent).not.toHaveBeenCalled();
  });
});

describe('InMemoryDedupStore TTL and bounded O(1) capacity eviction behavior', () => {
  it('enforces maxEntries capacity, monotonic TTL expiration, and handles prototype keys safely', () => {
    let now = 1_000_000;
    const store = new InMemoryDedupStore({
      maxEntries: 2,
      ttlMs: 1_000,
      clock: () => now,
    });

    expect(store.tryAcquire('__proto__')).toBe('acquired');
    store.markProcessed('__proto__');
    expect(store.tryAcquire('__proto__')).toBe('processed');

    now += 100;
    expect(store.tryAcquire('evt_a')).toBe('acquired');
    store.markProcessed('evt_a');
    expect(store.processedCount).toBe(2);

    // Duplicate hit does not disturb monotonic expiry ordering; inserting evt_b evicts oldest (__proto__).
    expect(store.tryAcquire('__proto__')).toBe('processed');
    now += 100;
    expect(store.tryAcquire('evt_b')).toBe('acquired');
    store.markProcessed('evt_b');
    expect(store.processedCount).toBe(2);
    expect(store.tryAcquire('evt_a')).toBe('processed');
    expect(store.tryAcquire('evt_b')).toBe('processed');
    expect(store.tryAcquire('__proto__')).toBe('acquired');
    store.release('__proto__');

    // Advance past TTL -> entries expire and can be acquired again.
    now += 2_000;
    expect(store.processedCount).toBe(0);
    expect(store.tryAcquire('evt_b')).toBe('acquired');
  });

  it('maintains bounded capacity cleanly across steady-state 2x maxEntries insertions', () => {
    let now = 5_000_000;
    const maxEntries = 500;
    const store = new InMemoryDedupStore({
      maxEntries,
      ttlMs: 60_000,
      clock: () => now,
    });

    for (let i = 0; i < maxEntries * 2; i += 1) {
      const id = `evt_${i}`;
      expect(store.tryAcquire(id)).toBe('acquired');
      store.markProcessed(id);
      now += 1;
    }

    expect(store.processedCount).toBe(maxEntries);
    // Oldest half was evicted; newest half remains processed.
    expect(store.tryAcquire('evt_0')).toBe('acquired');
    store.release('evt_0');
    expect(store.tryAcquire(`evt_${maxEntries * 2 - 1}`)).toBe('processed');

    // Advance past TTL -> all entries expire cleanly.
    now += 100_000;
    expect(store.processedCount).toBe(0);
  });

  it('bounds inFlight + processed combined capacity, expires stale inFlight locks, and validates options (L2)', () => {
    expect(() => new InMemoryDedupStore(null as unknown as never)).toThrow(
      PaymosConfigurationError,
    );
    expect(() => new InMemoryDedupStore({ inFlightTtlMs: 0 })).toThrow(PaymosConfigurationError);
    expect(
      () => new InMemoryDedupStore({ clock: 'not-a-fn' as unknown as () => number }),
    ).toThrow(PaymosConfigurationError);

    let now = 10_000;
    const store = new InMemoryDedupStore({
      maxEntries: 2,
      ttlMs: 60_000,
      inFlightTtlMs: 500,
      clock: () => now,
    });

    // Fill processed to capacity (2).
    expect(store.tryAcquire('p1')).toBe('acquired');
    store.markProcessed('p1');
    expect(store.tryAcquire('p2')).toBe('acquired');
    store.markProcessed('p2');
    expect(store.processedCount).toBe(2);

    // Acquiring two new inFlight entries evicts processed entries to keep total <= maxEntries.
    expect(store.tryAcquire('f1')).toBe('acquired');
    expect(store.inFlightCount + store.processedCount).toBeLessThanOrEqual(2);
    expect(store.tryAcquire('f2')).toBe('acquired');
    expect(store.inFlightCount).toBe(2);
    expect(store.processedCount).toBe(0);

    // Saturated inFlight refuses new entries with 'in_flight' instead of growing unboundedly.
    expect(store.tryAcquire('f3')).toBe('in_flight');
    expect(store.inFlightCount).toBe(2);

    // Advancing past inFlightTtlMs expires stale locks cleanly.
    now += 600;
    expect(store.inFlightCount).toBe(0);
    expect(store.tryAcquire('f1')).toBe('acquired');
  });

  it('enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test BEFORE dedup acquisition and onEvent (R10-A5-02)', async () => {
    // 1. Static config mismatch rejects registration and standalone route creation
    const mismatchServer1 = createHapiServer();
    await expect(
      mismatchServer1.register({
        plugin: paymosHapiPlugin,
        options: {
          apiKey: 'pk_live_hapi_1',
          apiSecret: 'sk_live_hapi_1',
          webhookSecret: 'whsec_test_mismatch',
        },
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    const mismatchServer2 = createHapiServer();
    await expect(
      mismatchServer2.register({
        plugin: paymosHapiPlugin,
        options: {
          apiKey: 'pk_test_hapi_1',
          apiSecret: 'sk_test_hapi_1',
          webhookRoute: {
            path: '/webhooks/paymos',
            webhookSecret: 'whsec_live_mismatch',
            onEvent: () => ({ ok: true }),
          },
        },
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosWebhookRoute({
        path: '/webhooks/paymos',
        apiKey: 'pk_live_hapi_2',
        webhookSecret: 'whsec_test_mismatch',
        onEvent: () => ({ ok: true }),
      }),
    ).toThrow(PaymosConfigurationError);

    // 2. Runtime strict boolean data.is_test check runs strictly BEFORE dedupStore.tryAcquire and onEvent
    const liveSecret = 'whsec_live_hapi_parity';
    const dedupStore = new InMemoryDedupStore();
    const onEvent = vi.fn(() => ({ ok: true }));
    const server = createHapiServer();

    await server.register({
      plugin: paymosHapiPlugin,
      options: {
        apiKey: 'pk_live_hapi_parity',
        apiSecret: 'sk_live_hapi_parity',
        webhookSecret: liveSecret,
        webhookRoute: {
          path: '/webhooks/live',
          dedupStore,
          nowSeconds: () => FIXED_NOW,
          onEvent,
        },
      },
    });

    // verifyWebhook fails closed when override secret prefix conflicts with pk_live_*
    const sampleBody = makeEventBody({
      event_id: 'evt_hapi_parity_1',
      data: { invoice_id: 'inv_1', is_test: false },
    });
    expect(
      server.paymos.verifyWebhook(
        sampleBody,
        signWebhook(sampleBody, 'whsec_test_conflict', FIXED_NOW),
        { secret: 'whsec_test_conflict', nowSeconds: FIXED_NOW },
      ),
    ).toBe(false);

    // Cross-env is_test: true, missing is_test, non-boolean is_test -> HTTP 403 environment_mismatch, ZERO dedup entries, ZERO onEvent calls
    for (const [idx, badData] of [
      { invoice_id: 'inv_1', is_test: true },
      { invoice_id: 'inv_1' },
      { invoice_id: 'inv_1', is_test: 'false' },
      { invoice_id: 'inv_1', is_test: 0 },
      { invoice_id: 'inv_1', is_test: null },
    ].entries()) {
      const badBody = makeEventBody({
        event_id: `evt_hapi_bad_env_${idx}`,
        data: badData,
      });
      const res = await server.inject({
        method: 'POST',
        url: '/webhooks/live',
        headers: {
          'content-type': 'application/json',
          'x-webhook-signature': signWebhook(badBody, liveSecret, FIXED_NOW),
        },
        payload: badBody,
      });
      expectProblemResponse(res, {
        status: 403,
        title: 'Forbidden',
        code: 'environment_mismatch',
        detail:
          'Webhook event environment (data.is_test) does not match the configured Paymos environment.',
      });
    }
    expect(dedupStore.processedCount).toBe(0);
    expect(dedupStore.inFlightCount).toBe(0);
    expect(onEvent).not.toHaveBeenCalled();

    // Valid live event with is_test: false succeeds and records dedup entry
    const okRes = await server.inject({
      method: 'POST',
      url: '/webhooks/live',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': signWebhook(sampleBody, liveSecret, FIXED_NOW),
      },
      payload: sampleBody,
    });
    expect(okRes.statusCode).toBe(200);
    expect(dedupStore.processedCount).toBe(1);
    expect(onEvent).toHaveBeenCalledTimes(1);
  });
});

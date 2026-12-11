# @paymos/hapi

Official **hapi v21** plugin for [Paymos](https://paymos.io) — a custodial crypto payment processor for merchants.

- **5 accepted crypto assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed token (`XAUT`).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI` (11 networks support withdrawals; `NEAR` and `SUI` are deposit-only).
- **45 fiat currencies** for checkout pricing, with a **1.0%** standard incoming processing fee and no Paymos withdrawal markup (only network gas applies).
- **Single API origin:** `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`), with API secrets formatted as `sk_test_*` / `sk_live_*`.
- **Canonical HMAC-SHA256 API client:** Full typed coverage for `invoices`, `paymentChannels`, `paymentChannelDeposits`, `refunds`, `withdrawals`, `balances`, and `system` — with isolated Payment and Payout clients, `redirect: 'manual'`, streaming response byte cap, total attempt timeout, safe retries, RFC 9457 `PaymosApiError`, and automatic secret redaction.
- **Hardened raw-body hapi webhook route:** Uses `payload: { parse: false, output: 'data', maxBytes }` so hapi v21 delivers exact unmodified raw `Buffer` bytes for HMAC-SHA256 verification without affecting JSON parsing on any other route.

## Requirements

- Node.js `>= 20.0.0`
- `@hapi/hapi` `^21.0.0`

## Installation

```bash
npm install @paymos/hapi @hapi/hapi
```

## Quick Start

```ts
import Hapi from '@hapi/hapi';
import { paymosHapiPlugin, PaymosApiError } from '@paymos/hapi';

const server = Hapi.server({ port: 3000, host: '0.0.0.0' });

await server.register({
  plugin: paymosHapiPlugin,
  options: {
    apiKey: process.env.PAYMOS_API_KEY,             // pk_test_... (Sandbox) or pk_live_... (Production)
    apiSecret: process.env.PAYMOS_API_SECRET,       // sk_test_... or sk_live_...
    payoutApiKey: process.env.PAYMOS_PAYOUT_KEY,    // Optional isolated rk_test_... / rk_live_...
    payoutApiSecret: process.env.PAYMOS_PAYOUT_SECRET, // sk_test_... or sk_live_...
    webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,  // whsec_...
    webhookRoute: {
      path: '/webhooks/paymos',
      onEvent: async (event, request) => {
        request.log(['paymos', 'webhook'], {
          eventId: event.event_id,
          eventType: event.event_type,
        });

        switch (event.event_type) {
          case 'invoice.paid':
          case 'invoice.paid_over':
            // Fulfill the merchant order (idempotently keyed on data.invoice_id)
            break;
          case 'withdrawal.completed':
            // Reconcile payout or refund completion
            break;
          case 'payment_channel.deposit.confirmed':
            // Credit customer balance only on confirmed deposits (is_final === true)
            break;
        }
      },
    },
  },
});

// Normal JSON routes on the same hapi server parse JSON payloads as usual
server.route({
  method: 'POST',
  path: '/checkout',
  handler: async (request, h) => {
    const { orderId, amount } = request.payload as { orderId: string; amount: string };

    try {
      const invoice = await request.paymos.client!.invoices.create({
        project_id: process.env.PAYMOS_PROJECT_ID!,
        amount,
        currency: 'USD', // Fiat-priced invoices omit `network`; payer selects asset and network on checkout
        external_order_id: orderId,
      });

      return h
        .response({
          invoice_id: invoice.invoice_id,
          payment_url: invoice.payment_url,
        })
        .code(201);
    } catch (err) {
      if (err instanceof PaymosApiError) {
        request.log(['paymos', 'error'], { status: err.status, code: err.code });
        return h.response({ status: err.status, code: err.code }).code(err.status);
      }
      throw err;
    }
  },
});

await server.start();
```

## Webhook-Only Services & Standalone Webhook Route

`apiKey` and `apiSecret` are optional. Webhook-only consumers can register `paymosHapiPlugin` with just `webhookSecret` and `webhookRoute`, or mount `createPaymosWebhookRoute` directly via `server.route(...)`:

```ts
import Hapi from '@hapi/hapi';
import { createPaymosWebhookRoute, InMemoryDedupStore } from '@paymos/hapi';

const server = Hapi.server({ port: 3000 });

server.route(
  createPaymosWebhookRoute({
    path: '/webhooks/paymos',
    webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,
    toleranceSeconds: 300,
    maxPayloadBytes: 1_048_576,
    dedupStore: new InMemoryDedupStore({ maxEntries: 10_000, ttlMs: 86_400_000 }),
    onEvent: async (event) => {
      // Handle verified Paymos webhook event
    },
  }),
);
```

### Webhook Security Guarantees

- Verifies `X-Webhook-Signature: t={unix},v1={hex}` over `{t}.{raw_body}` using `crypto.timingSafeEqual`.
- Supports multi-`v1=` signatures during Paymos 24-hour webhook secret rotation.
- Validates strict non-negative integer `t`, rejects duplicate `t=`, rejects non-64-hex `v1`, and enforces the replay window (`webhookToleranceSeconds`, default `300`, bounded `0..86400`).
- Validates all **18 canonical Paymos webhook event types** and envelope fields (`event_id`, `event_type`, `version >= 1`, `occurred_at >= 0`, `data` object) using a null-prototype lookup table and `Set` (immune to `Object.prototype` collisions).
- Tracks in-flight and processed deliveries via `WebhookDedupStore` (`InMemoryDedupStore` by default; pass a Redis/SQL implementation for multi-instance deployments). Concurrent duplicate deliveries receive HTTP `409 webhook_event_in_flight` instead of racing, and failed `onEvent` executions release the in-flight lock without marking the event processed so Paymos retries succeed.
- Returns strict **RFC 9457** `application/problem+json; charset=utf-8` error envelopes (`{ type, title, status, detail, code }`) with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`:
  - `401 invalid_signature` — missing/malformed/mismatched signature or unconfigured secret (no secret-presence oracle).
  - `401 webhook_timestamp_expired` — timestamp outside the replay window.
  - `413 payload_too_large` — payload exceeds `webhookMaxPayloadBytes`.
  - `400 invalid_payload` — invalid UTF-8, malformed JSON, or invalid Paymos envelope.
  - `500 webhook_handler_failed` — `onEvent` threw an unhandled error (static detail; internal exception messages are never leaked over HTTP).

## API Client Resources (`server.paymos.client` / `server.paymos.payoutClient`)

- `invoices`: `create`, `get`, `list`, `cancel`, `confirmPayment`, `simulatePayment`
- `paymentChannels`: `create`, `get`, `list`, `block`, `unblock`, `simulateDeposit`
- `paymentChannelDeposits`: `get`, `read`
- `refunds`: `create`, `get`, `list`, `simulate`
- `withdrawals`: `create`, `get`, `list`, `cancel`, `simulateCompletion` (use canonical network codes such as `"TRC20"`)
- `balances`: `get`
- `system`: `time`

`server.paymos` and `request.paymos` also expose `verifyWebhook(rawBody, signatureHeader, options?)` and `constructWebhookEvent(rawBody, signatureHeader, options?)` for custom route handlers.

## Documentation & Links

- [Paymos](https://paymos.io)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Verify Webhook Signatures](https://paymos.io/docs/webhooks/verify)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [Source Repository](https://github.com/Paymos-labs/hapi-paymos)

## License

MIT © 2026 Paymos Labs

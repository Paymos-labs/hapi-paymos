import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  PAYMOS_WITHDRAWAL_NETWORKS,
  assertValidWebhookSignature,
  buildCanonicalQuery,
  buildStringToSign,
  constructWebhookEvent,
  isPaymosWebhookEventType,
  parseWebhookPayload,
  parseWebhookSignatureHeader,
  sha256BodyHash,
  signRequestHeaders,
  verifyWebhookSignature,
} from '../src/index.js';

function signWebhookBody(secret: string, timestamp: number, rawBody: string): string {
  const sig = createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

describe('Paymos canonical signing & webhook conformance vectors', () => {
  it('matches post_signing vector from sdk-conformance contract.json', () => {
    const body = '{"amount":"10.00"}';
    expect(sha256BodyHash(body)).toBe(
      'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53',
    );

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: '1700000000',
      method: 'POST',
      path: '/v1/invoices',
      query: '',
      body,
    });

    expect(signed.signature).toBe('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
    expect(signed.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
    );
    expect(signed['X-Request-Timestamp']).toBe('1700000000');
  });

  it('matches post_empty_body_signing vector (empty string bodyHash, never sha256(""))', () => {
    expect(sha256BodyHash('')).toBe('');
    expect(sha256BodyHash(new Uint8Array(0))).toBe('');

    const stringToSign = buildStringToSign(
      '1700000000',
      'POST',
      '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      '',
      '',
    );
    expect(stringToSign).toBe(
      '1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n',
    );

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: 1700000000,
      method: 'post',
      path: '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      query: '',
      body: '',
    });

    expect(signed.signature).toBe('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');
    expect(signed.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
    );
  });

  it('matches get_query_signing vector with sorted RFC 3986 keys and repeated values', () => {
    const query = buildCanonicalQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
      unused: undefined,
      alsoNull: null,
    });
    expect(query).toBe('?limit=50&project_id=prj%2Fa&status=paid&status=paid_over');

    const signed = signRequestHeaders({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: '1700000000',
      method: 'GET',
      path: '/v1/invoices',
      query,
      body: '',
    });

    expect(signed.signature).toBe('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
  });

  it('matches webhook dual-v1 rotation vector from sdk-conformance contract.json', () => {
    const secret = 'whsec_test_secret';
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const header =
      't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';

    expect(
      verifyWebhookSignature(rawBody, header, secret, {
        nowSeconds: 1700000000,
        toleranceSeconds: 300,
      }),
    ).toBe(true);

    const event = constructWebhookEvent<{ invoice_id: string }>(rawBody, header, secret, {
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(event.event_id).toBe('evt_123');
    expect(event.event_type).toBe('invoice.paid');
    expect(event.version).toBe(1);
    expect(event.occurred_at).toBe(1700000000);
    expect(event.data.invoice_id).toBe('inv_123');
  });

  it('verifies TON raw, friendly, v1, and v2 webhook vectors from contract.json', () => {
    const secret = 'whsec_sdk_fixture';
    const vectors = [
      {
        name: 'invoice_raw',
        header:
          't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c',
        rawBody:
          '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      },
      {
        name: 'withdrawal_friendly',
        header:
          't=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e',
        rawBody:
          '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      },
      {
        name: 'refund_v2',
        header:
          't=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276',
        rawBody:
          '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      },
      {
        name: 'channel_deposit_v2',
        header:
          't=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f',
        rawBody:
          '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      },
    ];

    for (const vec of vectors) {
      const ev = constructWebhookEvent(vec.rawBody, vec.header, secret, {
        nowSeconds: 1700000000,
      });
      expect(ev.event_id, vec.name).toBe(`evt_${vec.name}`);
    }
  });

  it('strictly rejects malformed X-Webhook-Signature headers (duplicate t=, non-64-hex v1, negative t)', () => {
    const validHex = 'a'.repeat(64);
    expect(parseWebhookSignatureHeader(undefined)).toBeNull();
    expect(parseWebhookSignatureHeader('')).toBeNull();
    expect(parseWebhookSignatureHeader(['t=1,v1=' + validHex])).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,t=1700000001,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=-1,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=01700000000,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000.5,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader('t=1700000000,v1=shorthex')).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,v1=${'g'.repeat(64)}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,v1=bad,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,v1=${validHex},`)).toBeNull();

    const parsed = parseWebhookSignatureHeader(`t=0,v1=${validHex}`);
    expect(parsed).toEqual({ timestamp: 0, signatures: [validHex] });
  });

  it('validates all 18 canonical Paymos webhook event types and blocks Object.prototype bypass', () => {
    expect(PAYMOS_WEBHOOK_EVENT_TYPES).toHaveLength(18);

    const secret = 'whsec_test_18_events';
    const ts = 1700000000;

    for (const eventType of PAYMOS_WEBHOOK_EVENT_TYPES) {
      expect(isPaymosWebhookEventType(eventType)).toBe(true);
      const raw = JSON.stringify({
        event_id: `evt_${eventType}`,
        event_type: eventType,
        version: 1,
        occurred_at: ts,
        data: { status: 'ok' },
      });
      const header = signWebhookBody(secret, ts, raw);
      const event = constructWebhookEvent(raw, header, secret, { nowSeconds: ts });
      expect(event.event_type).toBe(eventType);
    }

    for (const protoKey of ['toString', 'constructor', '__proto__', 'valueOf', 'hasOwnProperty']) {
      expect(isPaymosWebhookEventType(protoKey)).toBe(false);
      const raw = JSON.stringify({
        event_id: 'evt_proto',
        event_type: protoKey,
        version: 1,
        occurred_at: ts,
        data: {},
      });
      expect(() => parseWebhookPayload(raw)).toThrow();
      expect(() => parseWebhookPayload(raw, { allowUnknownEventTypes: true })).toThrow();
    }

    const futureEventRaw = JSON.stringify({
      event_id: 'evt_future',
      event_type: 'invoice.future_type',
      version: 1,
      occurred_at: ts,
      data: {},
    });
    expect(() => parseWebhookPayload(futureEventRaw)).toThrow();
    expect(
      parseWebhookPayload(futureEventRaw, { allowUnknownEventTypes: true }).event_type,
    ).toBe('invoice.future_type');
  });

  it('rejects replay timestamps outside toleranceSeconds', () => {
    const secret = 'whsec_replay';
    const raw =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const header = signWebhookBody(secret, 1700000000, raw);

    expect(
      verifyWebhookSignature(raw, header, secret, { nowSeconds: 1700000300, toleranceSeconds: 300 }),
    ).toBe(true);

    expect(() =>
      assertValidWebhookSignature(raw, header, secret, {
        nowSeconds: 1700000301,
        toleranceSeconds: 300,
      }),
    ).toThrow(/replay window/i);

    expect(() =>
      assertValidWebhookSignature(raw, header, secret, {
        nowSeconds: 1699999699,
        toleranceSeconds: 300,
      }),
    ).toThrow(/replay window/i);
  });

  it('exports canonical Paymos asset and network constants accurately', () => {
    expect(PAYMOS_STABLECOINS).toEqual(['USDT', 'USDC', 'USD1', 'DAI']);
    expect(PAYMOS_GOLD_ASSETS).toEqual(['XAUT']);
    expect(PAYMOS_ACCEPTED_ASSETS).toEqual(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain('NEAR');
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain('SUI');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('NEAR');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain('SUI');
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toContain('TRC20');
  });
});

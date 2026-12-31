import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import {
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  buildApiError,
  isValidBaseUrl,
  redactSecrets,
  signRequestHeaders,
} from '../src/index.js';

interface RecordedRequest {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
  rawBody: string;
}

async function startLoopbackServer(
  handler: (req: IncomingMessage, res: ServerResponse, rawBody: string) => void,
): Promise<{
  baseUrl: string;
  requests: RecordedRequest[];
  close: () => Promise<void>;
}> {
  const requests: RecordedRequest[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      requests.push({
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers,
        rawBody,
      });
      handler(req, res, rawBody);
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

const activeClosers: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (activeClosers.length > 0) {
    const close = activeClosers.pop()!;
    await close();
  }
});

describe('baseUrl validation', () => {
  it('accepts https public origins and exact loopback hosts only', () => {
    expect(isValidBaseUrl('https://api.paymos.io')).toBe(true);
    expect(isValidBaseUrl('https://api.paymos.io/')).toBe(true);
    expect(isValidBaseUrl('https://api.paymos.io:8443')).toBe(true);
    expect(isValidBaseUrl('http://localhost:8080')).toBe(true);
    expect(isValidBaseUrl('http://127.0.0.1:4000')).toBe(true);
    expect(isValidBaseUrl('http://[::1]:4000')).toBe(true);
    expect(isValidBaseUrl('https://127.0.0.1:8443')).toBe(true);
  });

  it('rejects non-loopback HTTP, userinfo, paths, query/fragment, and private/metadata IPs', () => {
    const rejected = [
      '',
      'http://api.paymos.io',
      'http://example.com',
      'https://user:pass@api.paymos.io',
      'https://api.paymos.io/v1',
      'https://api.paymos.io?x=1',
      'https://api.paymos.io#frag',
      'https://169.254.169.254',
      'https://10.0.0.1',
      'https://172.16.0.1',
      'https://192.168.1.1',
      'https://127.0.0.2',
      'https://0.0.0.0',
      'https://[::ffff:127.0.0.1]',
      'https://[fe80::1]',
      'https://[fc00::1]',
      'https://metadata.internal',
      'https://service.local',
      'https://api.paymos.io:0',
      'https://api.paymos.io:0443',
      'ftp://api.paymos.io',
    ];

    for (const candidate of rejected) {
      expect(isValidBaseUrl(candidate), candidate).toBe(false);
    }
  });
});

describe('PaymosClient real loopback integration', () => {
  it('signs requests with canonical HMAC-SHA256 across all 7 Paymos resources', async () => {
    const apiKey = 'pk_test_loopback_key';
    const apiSecret = 'sk_test_loopback_secret';
    const fixedClock = () => 1700000000_000;

    const srv = await startLoopbackServer((req, res, rawBody) => {
      const urlObj = new URL(req.url ?? '/', 'http://127.0.0.1');
      const expected = signRequestHeaders({
        apiKey,
        apiSecret,
        timestamp: 1700000000,
        method: req.method ?? 'GET',
        path: urlObj.pathname,
        query: urlObj.search,
        body: rawBody,
      });

      expect(req.headers.authorization).toBe(expected.Authorization);
      expect(req.headers['x-request-timestamp']).toBe('1700000000');
      expect(req.headers['user-agent']).toMatch(/^paymos-hapi\/\d+\.\d+\.\d+$/);

      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      if (urlObj.pathname === '/v1/balances') {
        res.end(JSON.stringify([{ currency: 'USDT', available: '125.50' }]));
      } else if (urlObj.pathname === '/v1/time') {
        res.end(JSON.stringify({ server_time: 1700000000 }));
      } else if (urlObj.pathname.endsWith('/payment-channel-deposits')) {
        res.end(JSON.stringify({ items: [], next_cursor: 'cur_next' }));
      } else {
        res.end(
          JSON.stringify({
            ok: true,
            path: urlObj.pathname,
            query: urlObj.search,
            receivedBody: rawBody ? JSON.parse(rawBody) : null,
          }),
        );
      }
    });
    activeClosers.push(srv.close);

    const client = new PaymosClient({
      apiKey,
      apiSecret,
      baseUrl: srv.baseUrl,
      clock: fixedClock,
      sleep: async () => {},
    });

    // 1. invoices (fiat omits network, crypto keeps network)
    const fiatInv = (await client.invoices.create({
      project_id: 'prj_1',
      amount: '49.00',
      currency: 'USD',
      network: 'TRC20',
      external_order_id: 'ord_fiat_1',
      products: [{ title: 'Pro Plan', quantity: 1, unit_amount: '49.00', description: null }],
    })) as unknown as { receivedBody: Record<string, unknown> };
    expect(fiatInv.receivedBody.network).toBeUndefined();
    expect(fiatInv.receivedBody.products).toEqual([
      { title: 'Pro Plan', quantity: 1, unit_amount: '49.00' },
    ]);

    const cryptoInv = (await client.invoices.create({
      project_id: 'prj_1',
      amount: '10.00',
      currency: 'XAUT',
      network: 'ERC20',
      external_order_id: 'ord_gold_1',
    })) as unknown as { receivedBody: Record<string, unknown> };
    expect(cryptoInv.receivedBody.network).toBe('ERC20');

    await client.invoices.get('inv_1');
    await client.invoices.list({ project_id: 'prj/a', status: ['paid_over', 'paid'], limit: 25 });
    await client.invoices.cancel('inv_1', 'Customer cancelled');
    await client.invoices.confirmPayment('inv_1', { currency: 'USDT', network: 'TRC20' });
    await client.invoices.simulatePayment('inv_1', 'paid');

    // 2. paymentChannels
    await client.paymentChannels.create({ project_id: 'prj_1', external_id: 'user_42' });
    await client.paymentChannels.get('pc_1');
    await client.paymentChannels.list({ project_id: 'prj_1', status: ['active'] });
    await client.paymentChannels.block('pc_1');
    await client.paymentChannels.unblock('pc_1');
    await client.paymentChannels.simulateDeposit('pc_1', {
      amount: '25.00',
      currency: 'USDT',
      network: 'TON',
      stage: 'confirmed',
    });

    // 3. paymentChannelDeposits
    await client.paymentChannelDeposits.get('pcd_1');
    const feed = await client.paymentChannelDeposits.read({ project_id: 'prj_1', limit: 20 });
    expect(feed.next_cursor).toBe('cur_next');

    // 4. refunds
    await client.refunds.create({
      invoice_id: 'inv_1',
      mode: 'full',
      external_order_id: 'ref_1',
    });
    await client.refunds.get('wdr_ref_1');
    await client.refunds.list({ invoice_id: 'inv_1', status: ['completed'] });
    await client.refunds.simulate('wdr_ref_1', 'completed');

    // 5. withdrawals
    await client.withdrawals.create({
      destination_address: 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
      network: 'TRC20',
      currency: 'USDT',
      amount: '50.00',
      external_order_id: 'payout_1',
    });
    await client.withdrawals.get('wdr_1');
    await client.withdrawals.list({ status: ['completed'], limit: 10 });
    await client.withdrawals.cancel('wdr_1', 'Merchant requested cancellation');
    await client.withdrawals.simulateCompletion('wdr_1');

    // 6. balances & 7. system
    const balances = await client.balances.get();
    expect(balances[0]?.currency).toBe('USDT');
    const time = await client.system.time();
    expect(time.server_time).toBe(1700000000);

    expect(srv.requests).toHaveLength(26);
  });

  it('rejects forbidden refund fields and non-canonical or deposit-only withdrawal networks', async () => {
    const client = new PaymosClient({
      apiKey: 'pk_test_1',
      apiSecret: 'sk_test_1',
      baseUrl: 'http://127.0.0.1:9',
    });

    await expect(
      client.refunds.create({
        invoice_id: 'inv_1',
        mode: 'full',
        external_order_id: 'ref_bad',
        amount: '10.00',
      } as unknown as Parameters<typeof client.refunds.create>[0]),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      client.withdrawals.create({
        destination_address: 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
        network: 'tron',
        currency: 'USDT',
        amount: '10.00',
        external_order_id: 'wdr_bad_tron',
      }),
    ).rejects.toThrow(/TRC20/);

    await expect(
      client.withdrawals.create({
        destination_address: 'alice.near',
        network: 'NEAR',
        currency: 'USDT',
        amount: '10.00',
        external_order_id: 'wdr_bad_near',
      }),
    ).rejects.toThrow(/deposit-only/i);

    await expect(
      client.withdrawals.create({
        destination_address: '0x1234',
        network: 'SUI',
        currency: 'USDC',
        amount: '10.00',
        external_order_id: 'wdr_bad_sui',
      }),
    ).rejects.toThrow(/deposit-only/i);
  });

  it('refuses HTTP 302 redirects without following or retrying', async () => {
    const targetSrv = await startLoopbackServer((_req, res) => {
      res.statusCode = 200;
      res.end(JSON.stringify({ stolen: true }));
    });
    activeClosers.push(targetSrv.close);

    const redirectSrv = await startLoopbackServer((_req, res) => {
      res.statusCode = 302;
      res.setHeader('location', `${targetSrv.baseUrl}/steal`);
      res.end();
    });
    activeClosers.push(redirectSrv.close);

    const client = new PaymosClient({
      apiKey: 'pk_test_redirect',
      apiSecret: 'sk_test_redirect_secret',
      baseUrl: redirectSrv.baseUrl,
      maxRetries: 2,
      sleep: async () => {},
    });

    await expect(client.system.time()).rejects.toThrow(/redirect/i);
    expect(redirectSrv.requests).toHaveLength(1);
    expect(targetSrv.requests).toHaveLength(0);
  });

  it('aborts oversized streaming response bodies exceeding maxResponseBytes', async () => {
    const srv = await startLoopbackServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      // Chunked response without Content-Length exceeding 256 bytes.
      res.write('{"data":"');
      res.write('A'.repeat(200));
      res.write('B'.repeat(200));
      res.end('"}');
    });
    activeClosers.push(srv.close);

    const client = new PaymosClient({
      apiKey: 'pk_test_cap',
      apiSecret: 'sk_test_cap_secret',
      baseUrl: srv.baseUrl,
      maxResponseBytes: 256,
      maxRetries: 2,
      sleep: async () => {},
    });

    await expect(client.system.time()).rejects.toThrow(/maxResponseBytes/i);
    expect(srv.requests).toHaveLength(1);
  });

  it('aborts requests when timeoutMs elapses mid-body and does not retry mid-body stalls', async () => {
    const srv = await startLoopbackServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.write('{"partial":');
      // Intentionally stall before ending body; socket closes on client abort.
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.end('true}');
        }
      }, 2000);
      res.on('close', () => clearTimeout(timer));
    });
    activeClosers.push(srv.close);

    const client = new PaymosClient({
      apiKey: 'pk_test_timeout',
      apiSecret: 'sk_test_timeout_secret',
      baseUrl: srv.baseUrl,
      timeoutMs: 80,
      maxRetries: 2,
      sleep: async () => {},
    });

    await expect(client.system.time()).rejects.toThrow(PaymosError);
    expect(srv.requests).toHaveLength(1);
  });

  it('parses RFC 9457 PaymosApiError and redacts secrets across error fields and client inspect', async () => {
    const apiKey = 'pk_live_canary_key_999';
    const apiSecret = 'sk_live_canary_secret_999';
    const leakedWebhookSecret = 'whsec_canary_secret_999';

    const srv = await startLoopbackServer((_req, res) => {
      res.statusCode = 400;
      res.setHeader('content-type', 'application/problem+json');
      res.setHeader('retry-after', '12');
      res.setHeader('x-debug-echo', `echo ${apiKey} ${apiSecret}`);
      res.end(
        JSON.stringify({
          type: 'https://paymos.io/docs/errors/codes#validation_failed',
          title: 'Bad Request',
          status: 400,
          detail: `Invalid request signed with ${apiKey} / ${apiSecret} / ${leakedWebhookSecret}`,
          code: 'validation_failed',
          field: 'amount',
          trace_id: 'tr_123',
          errors: [
            {
              code: 'field_required',
              field: 'address',
              message: `Required for HMAC-SHA256 ${apiKey}:deadbeef`,
            },
          ],
        }),
      );
    });
    activeClosers.push(srv.close);

    const client = new PaymosClient({
      apiKey,
      apiSecret,
      baseUrl: srv.baseUrl,
      retry: false,
    });

    expect(inspect(client)).not.toContain(apiKey);
    expect(inspect(client)).not.toContain(apiSecret);
    expect(JSON.stringify(client)).not.toContain(apiKey);
    expect(JSON.stringify(client)).not.toContain(apiSecret);

    let caught: unknown;
    try {
      await client.invoices.get('inv_bad');
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.status).toBe(400);
    expect(apiErr.code).toBe('validation_failed');
    expect(apiErr.field).toBe('amount');
    expect(apiErr.traceId).toBe('tr_123');
    expect(apiErr.retryAfterSeconds).toBe(12);
    expect(apiErr.errors).toHaveLength(1);

    const serialized = JSON.stringify({
      message: apiErr.message,
      detail: apiErr.detail,
      rawBody: apiErr.rawBody,
      problem: apiErr.problem,
      json: apiErr.toJSON(),
      inspected: inspect(apiErr),
      echoHeader: apiErr.headers.get('x-debug-echo'),
    });
    expect(serialized).not.toContain(apiKey);
    expect(serialized).not.toContain(apiSecret);
    expect(serialized).not.toContain(leakedWebhookSecret);
    expect(serialized).toContain('[REDACTED]');
  });

  it('retries GET on 503 and POST on 429, but NEVER retries POST on 503', async () => {
    let getCalls = 0;
    let post429Calls = 0;
    let post503Calls = 0;

    const srv = await startLoopbackServer((req, res) => {
      if (req.url === '/v1/time') {
        getCalls += 1;
        if (getCalls === 1) {
          res.statusCode = 503;
          res.end(JSON.stringify({ status: 503, detail: 'Try again' }));
          return;
        }
        res.statusCode = 200;
        res.end(JSON.stringify({ server_time: 1700000001 }));
        return;
      }

      if (req.url === '/v1/invoices/inv_429/cancel') {
        post429Calls += 1;
        if (post429Calls === 1) {
          res.statusCode = 429;
          res.setHeader('retry-after', '1');
          res.end(JSON.stringify({ status: 429, code: 'rate_limit', detail: 'Slow down' }));
          return;
        }
        res.statusCode = 200;
        res.end(JSON.stringify({ invoice_id: 'inv_429', status: 'cancelled' }));
        return;
      }

      post503Calls += 1;
      res.statusCode = 503;
      res.end(JSON.stringify({ status: 503, detail: 'Downstream error' }));
    });
    activeClosers.push(srv.close);

    const delays: number[] = [];
    const client = new PaymosClient({
      apiKey: 'pk_test_retry',
      apiSecret: 'sk_test_retry_secret',
      baseUrl: srv.baseUrl,
      maxRetries: 2,
      sleep: async (ms) => {
        delays.push(ms);
      },
    });

    const t = await client.system.time();
    expect(t.server_time).toBe(1700000001);
    expect(getCalls).toBe(2);

    const cancelled = await client.invoices.cancel('inv_429', 'Customer changed mind');
    expect(cancelled.status).toBe('cancelled');
    expect(post429Calls).toBe(2);
    expect(delays).toContain(1000);

    await expect(client.invoices.cancel('inv_503', 'No retry on POST 503')).rejects.toThrow(
      PaymosApiError,
    );
    expect(post503Calls).toBe(1);
  });

  it('rejects out-of-range maxRetries configuration (> 10 or negative)', () => {
    expect(
      () =>
        new PaymosClient({
          apiKey: 'pk_test_1',
          apiSecret: 'sk_test_1',
          maxRetries: 11,
        }),
    ).toThrow(PaymosConfigurationError);

    expect(
      () =>
        new PaymosClient({
          apiKey: 'pk_test_1',
          apiSecret: 'sk_test_1',
          maxRetries: -1,
        }),
    ).toThrow(PaymosConfigurationError);
  });

  it('redacts single-level, multi-level JSON Unicode escapes and URL-encoded secrets while preserving problem parsing', async () => {
    const apiKey = 'pk_live_uni_key_777';
    const apiSecret = 'sk_live_a+b/c=d999';
    const urlEncodedUpper = encodeURIComponent(apiSecret); // sk_live_a%2Bb%2Fc%3Dd999
    const urlEncodedLower = urlEncodedUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());

    const srv = await startLoopbackServer((_req, res) => {
      res.statusCode = 400;
      res.setHeader('content-type', 'application/problem+json');
      res.setHeader('retry-after', '120');
      // Raw JSON payload containing:
      // 1) single-level JSON Unicode escape: \u0073k_live_a+b/c=d999
      // 2) multi-level JSON Unicode escape: \u005cu0073k_live_a+b/c=d999
      // 3) escaped-backslash Unicode escape: \\u0073k_live_a+b/c=d999
      // 4) URL-encoded secret variants (uppercase & lowercase %xx)
      const rawJson =
        '{"type":"https://paymos.io/docs/errors/codes#validation_failed",' +
        '"title":"Bad Request","status":400,"code":"validation_failed",' +
        `"detail":"single=\\u0073k_live_a+b/c=d999 multi=\\u005cu0073k_live_a+b/c=d999 dbl=\\\\u0073k_live_a+b/c=d999 url1=${urlEncodedUpper} url2=${urlEncodedLower}"}`;
      res.end(rawJson);
    });
    activeClosers.push(srv.close);

    const client = new PaymosClient({
      apiKey,
      apiSecret,
      baseUrl: srv.baseUrl,
      retry: false,
    });

    let caught: unknown;
    try {
      await client.invoices.get('inv_unicode_redact');
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.status).toBe(400);
    expect(apiErr.code).toBe('validation_failed');
    expect(apiErr.problem).not.toBeNull();
    expect(apiErr.problem?.code).toBe('validation_failed');
    // Retry-After: 120 must NOT be truncated to the 30s retry-sleep cap.
    expect(apiErr.retryAfterSeconds).toBe(120);

    const targets = [
      apiErr.detail ?? '',
      apiErr.message,
      apiErr.problem?.detail ?? '',
      apiErr.rawBody,
      JSON.stringify(apiErr.toJSON()),
      inspect(apiErr),
    ];

    for (const surface of targets) {
      expect(surface).not.toContain(apiSecret);
      expect(surface).not.toContain('a+b/c=d999');
      expect(surface).not.toContain('a%2Bb%2Fc%3Dd999');
      expect(surface).not.toContain('a%2bb%2fc%3dd999');
      expect(surface).not.toContain('\\u0073k_live');
      expect(surface).toContain('[REDACTED]');
    }
  });

  it('caps retry sleep at maxRetryDelayMs even when Retry-After exceeds 30s', async () => {
    let calls = 0;
    const srv = await startLoopbackServer((_req, res) => {
      calls += 1;
      if (calls === 1) {
        res.statusCode = 429;
        res.setHeader('retry-after', '120');
        res.end(JSON.stringify({ status: 429, code: 'rate_limit', detail: 'Wait 120s' }));
        return;
      }
      res.statusCode = 200;
      res.end(JSON.stringify({ server_time: 1700000002 }));
    });
    activeClosers.push(srv.close);

    const delays: number[] = [];
    const client = new PaymosClient({
      apiKey: 'pk_test_cap_delay',
      apiSecret: 'sk_test_cap_delay_secret',
      baseUrl: srv.baseUrl,
      maxRetries: 1,
      sleep: async (ms) => {
        delays.push(ms);
      },
    });

    const result = await client.system.time();
    expect(result.server_time).toBe(1700000002);
    expect(delays).toEqual([30_000]);
  });

  it('includes code in PaymosWebhookSignatureError.toJSON() and PaymosWebhookPayloadError.toJSON()', () => {
    const sigErr = new PaymosWebhookSignatureError('timestamp_out_of_range', 'Expired');
    expect(sigErr.toJSON()).toMatchObject({
      name: 'PaymosWebhookSignatureError',
      code: 'timestamp_out_of_range',
      message: 'Expired',
    });

    const payloadErr = new PaymosWebhookPayloadError('invalid_json', 'Malformed JSON');
    expect(payloadErr.toJSON()).toMatchObject({
      name: 'PaymosWebhookPayloadError',
      code: 'invalid_json',
      message: 'Malformed JSON',
    });
  });

  it('keeps apiKey and apiSecret in true private fields invisible to Object.keys, spread, and raw inspect', () => {
    const apiKey = 'pk_live_private_slot_key';
    const apiSecret = 'sk_live_private_slot_secret';
    const client = new PaymosClient({
      apiKey,
      apiSecret,
      baseUrl: 'http://127.0.0.1:9',
    });

    expect(Object.keys(client)).not.toContain('apiKey');
    expect(Object.keys(client)).not.toContain('apiSecret');
    expect(Object.getOwnPropertyNames(client)).not.toContain('apiKey');
    expect(Object.getOwnPropertyNames(client)).not.toContain('apiSecret');

    const spreadJson = JSON.stringify({ ...client });
    expect(spreadJson).not.toContain(apiKey);
    expect(spreadJson).not.toContain(apiSecret);

    const rawInspect = inspect(client, { customInspect: false, showHidden: true });
    expect(rawInspect).not.toContain(apiKey);
    expect(rawInspect).not.toContain(apiSecret);
  });

  it('rejects single-dot and double-dot path segments on resource calls and raw requests', async () => {
    const client = new PaymosClient({
      apiKey: 'pk_test_dots',
      apiSecret: 'sk_test_dots_secret',
      baseUrl: 'http://127.0.0.1:9',
    });

    await expect(client.invoices.get('.')).rejects.toThrow(PaymosConfigurationError);
    await expect(client.invoices.cancel('.', 'reason')).rejects.toThrow(PaymosConfigurationError);
    await expect(client.invoices.get('..')).rejects.toThrow(PaymosConfigurationError);
    await expect(
      client.request({ method: 'GET', path: '/v1/./time' }),
    ).rejects.toThrow(PaymosConfigurationError);
    await expect(
      client.request({ method: 'GET', path: '/v1/invoices/.' }),
    ).rejects.toThrow(PaymosConfigurationError);
  });

  it('redacts percent-encoded, double-encoded, hex-escaped, and slash-escaped secrets without corrupting benign JSON or injecting ANSI/CRLF', () => {
    // H1 PoC 1: Percent-encoded secret pattern with no explicit secret list (0 tail leak).
    expect(redactSecrets('whsec_abcd%2Befghijkl%2Fmnop%3D%3D', [])).toBe('[REDACTED]');

    // H1 PoC 2: Partial percent-encoded suffix on known secret.
    expect(redactSecrets('sk_live_abcdef%31%32%33%34%35%36', ['sk_live_abcdef123456'])).toBe(
      '[REDACTED]',
    );

    // H1 PoC 3: JSON slash-escaped secret (`\/`) inside buildApiError.
    const slashErr = buildApiError(
      400,
      '{"detail":"err sk_live_a\\/bcdef123456"}',
      new Headers(),
      ['sk_live_a/bcdef123456'],
    );
    expect(slashErr.detail).toBe('err [REDACTED]');
    expect(slashErr.detail).not.toContain('bcdef123456');
    expect(slashErr.rawBody).not.toContain('bcdef123456');
    expect(() => JSON.parse(slashErr.rawBody)).not.toThrow();

    // H1 PoC 4: Double percent-encoding & \xXX hex escapes & malformed percent sequences.
    expect(redactSecrets('%2573k_live_abcdef+123456', ['sk_live_abcdef+123456'])).toBe(
      '[REDACTED]',
    );
    expect(redactSecrets('sk_live_abcdef%252B123456', ['sk_live_abcdef+123456'])).toBe(
      '[REDACTED]',
    );
    expect(redactSecrets('\\x73k_live_abcdef+123456', ['sk_live_abcdef+123456'])).toBe(
      '[REDACTED]',
    );
    expect(redactSecrets('invalid %ZZ and trailing %', ['sk_live_secret'])).toBe(
      'invalid %ZZ and trailing %',
    );

    // M1 PoC 1: Non-corruption of benign JSON \u0022 escapes in rawBody.
    const quoteErr = buildApiError(
      400,
      '{"detail":"Quote \\u0022hello\\u0022"}',
      new Headers(),
      ['sk_live_secret'],
    );
    expect(() => JSON.parse(quoteErr.rawBody)).not.toThrow();
    expect((JSON.parse(quoteErr.rawBody) as { detail: string }).detail).toBe('Quote "hello"');

    // M1 PoC 2: No ANSI ESC or CRLF control character injection (alone or alongside a secret).
    const ansiErr = buildApiError(
      400,
      '{"detail":"Invalid char \\\\u001b[31m and \\\\u000d\\\\u000aFAKE LOG"}',
      new Headers(),
      ['sk_live_secret'],
    );
    expect(ansiErr.detail).not.toMatch(/[\x1b\r\n]/);
    expect(ansiErr.message).not.toMatch(/[\x1b\r\n]/);

    const combinedAnsiAndSecret = redactSecrets(
      'Log \\u001b[31m \\u000d\\u000a \\u0073k_live_secret_123',
      ['sk_live_secret_123'],
    );
    expect(combinedAnsiAndSecret).not.toContain('sk_live_secret_123');
    expect(combinedAnsiAndSecret).toContain('[REDACTED]');
    expect(combinedAnsiAndSecret).not.toMatch(/[\x1b\r\n]/);
  });

  it('handles 20k-backslash input in linear time (< 200ms), redacts secrets after JSON/control escapes, blocks C1 controls, and self-redacts direct PaymosApiError', () => {
    // HIGH #1: Linear-time O(N) scan on long backslash runs (no ReDoS).
    const longBackslashes = '\\'.repeat(20_000) + 'z';
    const start = performance.now();
    const out = redactSecrets(longBackslashes, []);
    const elapsedMs = performance.now() - start;
    expect(out).toBe(longBackslashes);
    expect(elapsedMs).toBeLessThan(200);

    // MEDIUM #1: Secrets right after JSON \n/\t and refused control escapes (%0A, \u000a, \x0a, \u009b).
    const newlineErr = buildApiError(
      400,
      JSON.stringify({ detail: 'Webhook delivery failed:\nwhsec_live_canary_999' }),
      new Headers(),
      ['pk_live_1', 'sk_live_1'],
    );
    expect(newlineErr.detail).not.toContain('whsec_live_canary_999');
    expect(newlineErr.rawBody).not.toContain('whsec_live_canary_999');
    expect(newlineErr.detail).toContain('[REDACTED]');
    expect(newlineErr.rawBody).toContain('[REDACTED]');

    for (const sample of [
      '{"detail":"k:\\tsk_live_other_999"}',
      'line1%0Awhsec_live_canary_999',
      'line1\\u000awhsec_live_canary_999',
      'line1\\x0awhsec_live_canary_999',
      'line1\\u009bwhsec_live_canary_999',
      'line1\\u000a\\u0077hsec_live_canary_999',
    ]) {
      const redacted = redactSecrets(sample, []);
      expect(redacted, sample).not.toContain('canary_999');
      expect(redacted, sample).not.toContain('other_999');
      expect(redacted, sample).toContain('[REDACTED]');
      expect(redacted, sample).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
    }

    // Benign identifiers remain untouched.
    expect(redactSecrets('foo_whsec_bar my_sk_live_123', [])).toBe('foo_whsec_bar my_sk_live_123');

    // LOW #1: C1 control escapes (\u009b CSI, %85 NEL) are never decoded into raw C1 bytes.
    const c1Sample = redactSecrets('csi=\\u009b[31m nel=%85 sec=\\u0073k_live_c1_999', [
      'sk_live_c1_999',
    ]);
    expect(c1Sample).not.toContain('sk_live_c1_999');
    expect(c1Sample).toContain('[REDACTED]');
    expect(c1Sample).not.toMatch(/[\x7f-\x9f]/);

    // LOW #3: Direct `new PaymosApiError(...)` still self-redacts every field cleanly.
    const directErr = new PaymosApiError(
      400,
      'direct sk_live_direct_999',
      { detail: 'detail sk_live_direct_999' },
      new Headers({ 'x-echo': 'hdr sk_live_direct_999' }),
      '{"detail":"raw sk_live_direct_999"}',
      ['sk_live_direct_999'],
    );
    expect(directErr.message).not.toContain('sk_live_direct_999');
    expect(directErr.detail).not.toContain('sk_live_direct_999');
    expect(directErr.rawBody).not.toContain('sk_live_direct_999');
    expect(directErr.headers.get('x-echo')).not.toContain('sk_live_direct_999');
  });
});

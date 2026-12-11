import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const esmEntry = resolve(rootDir, 'dist', 'esm', 'index.js');
const cjsEntry = resolve(rootDir, 'dist', 'cjs', 'index.js');

const EXPECTED_EXPORTS = [
  'paymosHapiPlugin',
  'createPaymosWebhookRoute',
  'PaymosClient',
  'InMemoryDedupStore',
  'verifyWebhookSignature',
  'constructWebhookEvent',
  'signRequestHeaders',
  'PaymosApiError',
  'PaymosError',
  'PaymosConfigurationError',
  'PaymosWebhookSignatureError',
  'PaymosWebhookPayloadError',
  'PAYMOS_WEBHOOK_EVENT_TYPES',
  'PAYMOS_STABLECOINS',
  'PAYMOS_GOLD_ASSETS',
  'PAYMOS_DEPOSIT_NETWORKS',
  'PAYMOS_WITHDRAWAL_NETWORKS',
] as const;

function isCiEnvironment(): boolean {
  const ci = process.env.CI;
  return Boolean(ci && ci !== 'false' && ci !== '0');
}

describe('dual ESM + CJS build artifacts', () => {
  it('exposes matching runtime API from built dist/esm and dist/cjs', async () => {
    const hasEsm = existsSync(esmEntry);
    const hasCjs = existsSync(cjsEntry);

    if (!hasEsm || !hasCjs) {
      if (isCiEnvironment()) {
        throw new Error(
          'Built dist/esm/index.js and dist/cjs/index.js are required in CI. Run `npm run build` before `npm test`.',
        );
      }
      return;
    }

    const esmMod = (await import(pathToFileURL(esmEntry).href)) as Record<string, unknown>;
    const require = createRequire(import.meta.url);
    const cjsMod = require(cjsEntry) as Record<string, unknown>;

    for (const symbol of EXPECTED_EXPORTS) {
      expect(esmMod[symbol], `ESM missing ${symbol}`).toBeDefined();
      expect(cjsMod[symbol], `CJS missing ${symbol}`).toBeDefined();
    }

    expect(esmMod.default).toBe(esmMod.paymosHapiPlugin);
    expect(cjsMod.default).toBe(cjsMod.paymosHapiPlugin);
  });
});

// A scan whose caller has gone is not charged: the report has nowhere to go.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Billing, SKILL_SCAN, type ToolAnswer } from '../src/billing.ts';
import { createStandby, type PlatformActor } from '../src/standby.ts';
import { ERAS, SCANNED, recordingMeter } from './helpers.ts';

const OK: ToolAnswer = { isError: false, payload: { ok: true } };
const refusal = (error: string, message: string): ToolAnswer => ({ isError: true, payload: { status: 'error', error, message, charged: false } });

test('a caller that cancelled before the work finished is not charged, and its reservation is released', async () => {
  const meter = recordingMeter(10);
  const billing = new Billing(meter, () => {});
  const controller = new AbortController();
  const answer = await billing.metered(SKILL_SCAN, () => (controller.abort(), OK), refusal, { signal: controller.signal });
  assert.equal(answer.isError, true);
  assert.equal((answer.payload as Record<string, unknown>).error, 'request_cancelled');
  assert.deepEqual(meter.charges, []);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
  // Positive controls: a signal that has not aborted, and no signal, are charged as before.
  assert.equal((await billing.metered(SKILL_SCAN, () => OK, refusal, { signal: new AbortController().signal })).isError, false);
  assert.equal((await billing.metered(SKILL_SCAN, () => OK, refusal)).isError, false);
  assert.deepEqual(meter.charges, [SKILL_SCAN, SKILL_SCAN]);
});

test('work that has failed is not charged whether or not the caller is still there', async () => {
  const meter = recordingMeter(10);
  const billing = new Billing(meter, () => {});
  const failed: ToolAnswer = { isError: true, payload: { error: 'x' } };
  assert.deepEqual(await billing.metered(SKILL_SCAN, () => failed, refusal, { signal: new AbortController().signal }), failed);
  assert.deepEqual(meter.charges, []);
});

// What each way of going away really does, through the real HTTP listener and the real MCP client.
// Where the abort signal reaches the call, the scan is not charged; where it does not (a cancel message
// on the 2025 protocol arrives in a separate request, and the server keeps no state between requests),
// the scan finishes and is charged. The README and the comments in tools.ts say exactly this, and these
// tests are what keeps them true: if the SDK starts delivering the cancel, the legacy case here fails and
// the docs and comments are to be changed with it.
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const URL_OK = 'https://github.com/acme/widgets';

async function goAway(how: 'abort' | 'close' | 'drop', era: (typeof ERAS)[number] | undefined): Promise<{ charges: string[]; scansFinished: number }> {
  const charges: string[] = [];
  const actor: PlatformActor = {
    isAtHome: () => true,
    config: { get: (key: string) => (key === 'userId' ? 'user-1' : undefined) },
    getChargingManager: () => ({ getPricingInfo: () => ({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03 } }), calculateMaxEventChargeCountWithinLimit: () => 100 - charges.length }),
    charge: async ({ eventName }) => {
      charges.push(eventName);
      return { chargedCount: 1, eventChargeLimitReached: false };
    },
    setStatusMessage: async () => {},
  };
  let release!: () => void;
  const held = new Promise<void>((resolve) => (release = resolve));
  let started = 0;
  let scansFinished = 0;
  const standby = createStandby({ actor, log: () => {}, scanEnv: { tmpRoot: '/unused' }, scan: async () => (started++, await held, scansFinished++, SCANNED) });
  const server = createServer(standby.listener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const headers = { 'x-apify-user-id': 'user-1' };
  let client: Client | undefined;
  try {
    if (how === 'drop') {
      // A caller whose connection is cut: a raw request, destroyed once the scan has started.
      const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'scan_skill', arguments: { url: URL_OK } } });
      const gone = httpRequest({ host: '127.0.0.1', port, method: 'POST', path: '/mcp', headers: { ...headers, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'content-length': Buffer.byteLength(body) } });
      gone.on('error', () => {});
      gone.end(body);
      while (started < 1) await pause(5);
      gone.destroy();
    } else {
      client = new Client({ name: 'cancel-test', version: '1.0.0' }, { versionNegotiation: era } as never);
      await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers } }));
      const controller = new AbortController();
      const call = client.callTool({ name: 'scan_skill', arguments: { url: URL_OK } }, { signal: controller.signal }).catch(() => 'gone');
      while (started < 1) await pause(5);
      if (how === 'abort') controller.abort();
      else await client.close();
      await call;
    }
    await pause(150); // the cancel or the close reaches the server while the scan is still running
    release();
    while (scansFinished < 1) await pause(5);
    await pause(250); // the charge, if there is one, is sent after the scan returns
    return { charges, scansFinished };
  } finally {
    release();
    await client?.close().catch(() => {});
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('a dropped connection is not charged, on either protocol', async () => {
  assert.deepEqual(await goAway('drop', undefined), { charges: [], scansFinished: 1 }, 'the scan still ran to its end');
  for (const era of ERAS) assert.deepEqual((await goAway('close', era)).charges, [], JSON.stringify(era));
});

test('a cancel message on the 2026-07-28 protocol is not charged', async () => {
  assert.deepEqual((await goAway('abort', ERAS[1])).charges, []);
});

test('a cancel message on the 2025 protocol does NOT stop the charge: the documented limitation', async () => {
  assert.deepEqual((await goAway('abort', ERAS[0])).charges, [SKILL_SCAN], 'the scan finished and was charged; closing the connection is what avoids the charge');
});

// The platform wiring main.ts runs, driven with a stand-in for the Apify SDK's Actor that says it is
// at home (no network, no Apify API): a real MCP client over the real HTTP listener. A misnamed
// pricing event, or a priced dataset-item event, must refuse paid scans and raise a status message,
// never serve them free or charge for free items; correct pricing must charge; a caller from
// another account must be refused. The batch run's gate is the same one, without a caller.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { DEFAULT_DATASET_ITEM_EVENT, SKILL_SCAN } from '../src/billing.ts';
import { createPlatform, createStandby, type PlatformActor } from '../src/standby.ts';
import { SCANNED } from './helpers.ts';


function fakeActor(prices: Record<string, number>, runUserId = 'user-1') {
  const charges: string[] = [];
  const statusMessages: string[] = [];
  const actor: PlatformActor = {
    isAtHome: () => true,
    config: { get: (key: string) => (key === 'userId' ? runUserId : undefined) },
    getChargingManager: () => ({
      getPricingInfo: () => ({ isPayPerEvent: true, perEventPrices: prices }),
      // As the SDK at home: an event the pricing does not list is free and unlimited.
      calculateMaxEventChargeCountWithinLimit: (event: string) => (prices[event] ? 100 - charges.length : Infinity),
    }),
    charge: async ({ eventName }) => {
      charges.push(eventName);
      return { chargedCount: 1, eventChargeLimitReached: false };
    },
    setStatusMessage: async (message: string) => {
      statusMessages.push(message);
    },
  };
  return { actor, charges, statusMessages };
}

async function withStandby(actor: PlatformActor, headers: Record<string, string>, body: (client: Client) => Promise<void>) {
  const scans: unknown[] = [];
  const standby = createStandby({ actor, log: () => {}, scanEnv: { tmpRoot: '/unused' }, scan: async (url) => (scans.push(url), SCANNED) });
  const server = createServer(standby.listener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const client = new Client({ name: 'standby-test', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers } }));
  try {
    await body(client);
  } finally {
    await client.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  return { standby, scans };
}

async function scan(client: Client) {
  const result = (await client.callTool({ name: 'scan_skill', arguments: { url: 'https://github.com/acme/widgets' } })) as { isError?: boolean; structuredContent?: Record<string, any> };
  return { isError: result.isError === true, payload: result.structuredContent ?? {} };
}

test('a misnamed Console event: paid scans are refused (not served free) and the run says so', async () => {
  const { actor, charges, statusMessages } = fakeActor({ skill_scan: 0.03 });
  const { standby, scans } = await withStandby(actor, { 'x-apify-user-id': 'user-1' }, async (client) => {
    const first = await scan(client);
    assert.equal(first.isError, true);
    assert.equal(first.payload.error, 'pricing_misconfigured');
    assert.equal((await scan(client)).payload.error, 'pricing_misconfigured');
    const free = (await client.callTool({ name: 'list_checks', arguments: {} })) as { isError?: boolean };
    assert.notEqual(free.isError, true, 'the free tool still works');
  });
  assert.deepEqual(scans, [], 'nothing scanned');
  assert.deepEqual(charges, [], 'nothing charged');
  assert.equal(statusMessages.length, 1, 'one status message the run shows');
  assert.match(statusMessages[0]!, /PRICING MISCONFIGURED/);
  assert.equal(standby.alerted(), true, 'the run ends as failed (main.ts exits with code 1)');
});

test('a priced apify-default-dataset-item event: paid scans are refused, so no free item is ever charged', async () => {
  const { actor, charges, statusMessages } = fakeActor({ [SKILL_SCAN]: 0.03, [DEFAULT_DATASET_ITEM_EVENT]: 0.001 });
  const { scans } = await withStandby(actor, { 'x-apify-user-id': 'user-1' }, async (client) => {
    assert.equal((await scan(client)).payload.error, 'pricing_misconfigured');
  });
  assert.deepEqual(scans, []);
  assert.deepEqual(charges, []);
  assert.match(statusMessages[0] ?? '', /apify-default-dataset-item/);
});

test('correct pricing: a scan is charged once, and no alert is raised', async () => {
  const { actor, charges, statusMessages } = fakeActor({ [SKILL_SCAN]: 0.03, 'apify-actor-start': 0.00005 });
  const { standby, scans } = await withStandby(actor, { 'x-apify-user-id': 'user-1' }, async (client) => {
    assert.equal((await scan(client)).isError, false);
  });
  assert.deepEqual(scans, ['https://github.com/acme/widgets']);
  assert.deepEqual(charges, [SKILL_SCAN]);
  assert.deepEqual(statusMessages, []);
  assert.equal(standby.alerted(), false);
});

test('a caller from another Apify account (the Actor set to multi-tenant) is refused, uncharged, with an alert', async () => {
  const { actor, charges, statusMessages } = fakeActor({ [SKILL_SCAN]: 0.03 }, 'creator');
  const { scans } = await withStandby(actor, { 'x-apify-user-id': 'a-user' }, async (client) => {
    assert.equal((await scan(client)).payload.error, 'tenancy_misconfigured');
  });
  assert.deepEqual(scans, []);
  assert.deepEqual(charges, []);
  assert.match(statusMessages[0] ?? '', /TENANCY MISCONFIGURED/);
});

test('the batch run\'s gate is the same pricing gate, with no caller', () => {
  const misnamed = createPlatform(fakeActor({ 'Skill scan': 0.03 }).actor, () => {});
  assert.equal(misnamed.gate(undefined)?.error, 'pricing_misconfigured');
  assert.equal(misnamed.alerted(), true);
  const right = createPlatform(fakeActor({ [SKILL_SCAN]: 0.03 }).actor, () => {});
  assert.equal(right.gate(undefined), undefined, 'positive control');
  assert.equal(right.alerted(), false);
});

test('the Standby server shares one rate limit across requests: a third scan at once is refused, free, and a slot frees when one ends', async () => {
  const { actor, charges } = fakeActor({ [SKILL_SCAN]: 0.03 });
  let release!: () => void;
  const held = new Promise<void>((resolve) => (release = resolve));
  let started = 0;
  const standby = createStandby({ actor, log: () => {}, scanEnv: { tmpRoot: '/unused' }, scan: async () => (started++, await held, SCANNED) });
  const server = createServer(standby.listener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const clients: Client[] = [];
  const open = async () => {
    const c = new Client({ name: 'limit-test', version: '1.0.0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers: { 'x-apify-user-id': 'user-1' } } }));
    clients.push(c);
    return c;
  };
  try {
    const [a, b, c] = [await open(), await open(), await open()];
    const first = scan(a);
    const second = scan(b);
    while (started < 2) await new Promise((r) => setTimeout(r, 5));
    const third = await scan(c);
    assert.equal(third.payload.error, 'rate_limited');
    assert.equal(third.payload.charged, false);
    assert.equal(started, 2, 'the refused call did no work');
    release();
    assert.equal((await first).isError, false);
    assert.equal((await second).isError, false);
    assert.equal((await scan(c)).isError, false, 'positive control: with the slots free, the scan runs');
    assert.deepEqual(charges, [SKILL_SCAN, SKILL_SCAN, SKILL_SCAN]);
  } finally {
    release();
    for (const c of clients) await c.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

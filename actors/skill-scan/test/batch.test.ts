// A batch run (started from the input form, the API or a schedule, not Standby): one dataset item per
// URL. A successful scan's item is written first and charged after, in one call the Apify SDK makes
// (`Actor.pushData(item, 'skill-scan')`: it writes within the run's limit, then charges), as
// docs.apify.com's pay-per-event page says to: "Charge for results after they're saved". Free items
// for everything else. A write that fails is logged and the run goes on. Every refusal has a
// positive control.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SKILL_SCAN, type ChargeOutcome, type GateRefusal, type ToolAnswer } from '../src/billing.ts';
import { MAX_URLS, runBatch, type BatchDeps } from '../src/batch.ts';

const OK_URL = 'https://github.com/ok/one';
const OK2 = 'https://github.com/ok/two';
const DOWN = 'https://github.com/down/repo';

/** A stand-in scan: a success for ok URLs, a free error for the rest, recording every call. */
function fakeScan(log: string[]) {
  return async (url: unknown): Promise<ToolAnswer> => {
    log.push(`scan ${String(url)}`);
    if (typeof url === 'string' && url.startsWith('https://github.com/ok')) return { isError: false, payload: { url, status: 'scanned', event: SKILL_SCAN, skills: [] } };
    return { isError: true, payload: { url, status: 'error', error: 'repo_not_found', message: 'no', charged: false } };
  };
}

interface Options {
  limit?: number;
  gate?: () => GateRefusal | undefined;
  /** What the SDK's charge reports (0 when the run is not pay-per-event). */
  chargedCount?: number;
  /** URLs whose charged write throws (after the SDK may have written the item). */
  failCharged?: string[];
  /** URLs whose free write throws. */
  failFree?: string[];
}

function deps(log: string[], options: Options = {}) {
  let charged = 0;
  const limit = options.limit ?? 10;
  const written: Array<Record<string, any>> = [];
  const logged: string[] = [];
  const d: BatchDeps = {
    remaining: () => limit - charged,
    gate: options.gate ?? (() => undefined),
    scan: fakeScan(log),
    push: async (item) => {
      if (options.failFree?.includes(String(item.url))) throw new Error('dataset API down');
      log.push(`write ${String(item.url)} ${String(item.status)}`);
      written.push(item);
    },
    pushCharged: async (item, event): Promise<ChargeOutcome> => {
      if (options.failCharged?.includes(String(item.url))) throw new Error('dataset API down');
      // The SDK writes the item, then charges it.
      log.push(`write ${String(item.url)} ${String(item.status)}`);
      written.push(item);
      log.push(`charge ${event}`);
      const count = options.chargedCount ?? 1;
      charged += count;
      return { chargedCount: count, eventChargeLimitReached: limit - charged <= 0 };
    },
    log: (message) => logged.push(message),
  };
  return { d, written, logged };
}

test('one item per URL, in order: each successful scan is written, then charged; free items are only written', async () => {
  const log: string[] = [];
  const { d, written } = deps(log);
  const result = await runBatch({ urls: [OK_URL, DOWN, OK2] }, d);
  assert.deepEqual(log, [
    `scan ${OK_URL}`,
    `write ${OK_URL} scanned`,
    `charge ${SKILL_SCAN}`,
    `scan ${DOWN}`,
    `write ${DOWN} error`,
    `scan ${OK2}`,
    `write ${OK2} scanned`,
    `charge ${SKILL_SCAN}`,
  ]);
  assert.deepEqual(written.map((i) => [i.event ?? null, i.charged ?? null]), [[SKILL_SCAN, null], [null, false], [SKILL_SCAN, null]]);
  assert.deepEqual(result, { ok: true, charged: 2, uncharged: 0, free: 1, failedWrites: 0 });
});

test('a scan the SDK did not bill (a run that is not pay-per-event) is counted as uncharged, not charged', async () => {
  const log: string[] = [];
  const { d } = deps(log, { chargedCount: 0 });
  const result = await runBatch({ urls: [OK_URL] }, d);
  assert.deepEqual(result, { ok: true, charged: 0, uncharged: 1, free: 0, failedWrites: 0 });
});

test('a write that fails does not end the run: it is logged as possibly charged, and the next URLs are scanned', async () => {
  const log: string[] = [];
  const { d, written, logged } = deps(log, { failCharged: [OK_URL], failFree: [DOWN] });
  const result = await runBatch({ urls: [OK_URL, DOWN, OK2] }, d);
  assert.deepEqual(written.map((i) => i.url), [OK2], 'the later URL is still scanned and written');
  assert.deepEqual(result, { ok: true, charged: 1, uncharged: 0, free: 0, failedWrites: 2 });
  assert.equal(logged.length, 2);
  assert.match(logged[0]!, /may have been written and charged/);
  assert.match(logged[0]!, new RegExp(OK_URL));
  assert.match(logged[1]!, /could not be written/);
});

test('at the run\'s spending limit the remaining URLs are not scanned; each gets a free spending_limit item', async () => {
  const log: string[] = [];
  const { d, written } = deps(log, { limit: 1 });
  const result = await runBatch({ urls: [OK_URL, OK2, 'https://github.com/ok/three'] }, d);
  assert.deepEqual(
    log.filter((l) => l.startsWith('scan') || l.startsWith('charge')),
    [`scan ${OK_URL}`, `charge ${SKILL_SCAN}`],
    'one scan for a budget of one, and nothing scanned after it',
  );
  assert.deepEqual(written.map((i) => [i.url, i.error ?? i.status, i.charged ?? null]), [
    [OK_URL, 'scanned', null],
    [OK2, 'spending_limit', false],
    ['https://github.com/ok/three', 'spending_limit', false],
  ]);
  assert.match(written[1]!.message, /nothing was charged/);
  assert.deepEqual(result, { ok: true, charged: 1, uncharged: 0, free: 2, failedWrites: 0 });
});

test('free errors do not use the budget: a budget of one still pays for the one scan that succeeds', async () => {
  const log: string[] = [];
  const { d, written } = deps(log, { limit: 1 });
  await runBatch({ urls: [DOWN, OK_URL] }, d);
  assert.deepEqual(written.map((i) => i.status), ['error', 'scanned']);
});

test('the platform gate refuses every scan before any work when the pricing is misconfigured', async () => {
  const log: string[] = [];
  const refusal: GateRefusal = { error: 'pricing_misconfigured', message: 'misconfigured: not charged' };
  const { d, written } = deps(log, { gate: () => refusal });
  const result = await runBatch({ urls: [OK_URL, OK2] }, d);
  assert.ok(!log.some((l) => l.startsWith('scan') || l.startsWith('charge')), log.join('\n'));
  assert.deepEqual(written.map((i) => [i.url, i.error, i.charged]), [
    [OK_URL, 'pricing_misconfigured', false],
    [OK2, 'pricing_misconfigured', false],
  ]);
  assert.deepEqual(result, { ok: false, charged: 0, uncharged: 0, free: 2, failedWrites: 0 });
});

test('invalid input is one free invalid_input item, and nothing is scanned', async () => {
  const many = Array.from({ length: MAX_URLS + 1 }, (_, i) => `https://github.com/s/r${i}`);
  for (const input of [null, {}, { urls: [] }, { urls: OK_URL }, { urls: [42] }, { urls: many }, { urls: [OK_URL, OK_URL] }]) {
    const log: string[] = [];
    const { d, written } = deps(log);
    const result = await runBatch(input, d);
    assert.equal(written.length, 1, JSON.stringify(input));
    assert.equal(written[0]!.error, 'invalid_input', JSON.stringify(input));
    assert.equal(written[0]!.charged, false);
    assert.ok(!log.some((l) => l.startsWith('scan')), JSON.stringify(input));
    assert.equal(result.ok, false);
  }
  // Positive control: five distinct URLs are accepted.
  const log: string[] = [];
  const { d, written } = deps(log, { limit: 20 });
  await runBatch({ urls: many.slice(0, MAX_URLS) }, d);
  assert.equal(written.length, MAX_URLS);
  assert.equal(MAX_URLS, 5);
});

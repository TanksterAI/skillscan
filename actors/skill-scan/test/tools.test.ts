// The two MCP tools through the real MCP client: what is charged, what is free, and the order of the
// gate, the rate limit and the billing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CHECKS } from '../../../src/index.mjs';
import { Billing, SKILL_SCAN, type GateRefusal, type ToolAnswer } from '../src/billing.ts';
import { RATE_LIMIT, RATE_LIMIT_WITH_TOKEN, createLimiter } from '../src/limiter.ts';
import { parseGithubUrl } from '../src/github.ts';
import { FREE_TOOLS, PAID_TOOLS, SCAN_DESCRIPTION, SERVER_VERSION, createActorServer, listChecks, type ScanFn } from '../src/tools.ts';
import { SCANNED_TEXT_NOTE } from '../src/untrusted.ts';
import { SCANNED, call, connect, recordingMeter } from './helpers.ts';

const URL_OK = 'https://github.com/acme/widgets';
const failure = (error: string): ToolAnswer => ({ isError: true, payload: { status: 'error', error, message: 'no', charged: false } });

function setup(scan: ScanFn, options: { limit?: number; gate?: () => GateRefusal | undefined; limiter?: ReturnType<typeof createLimiter> } = {}) {
  const meter = recordingMeter(options.limit ?? Infinity);
  const limiter = options.limiter ?? createLimiter();
  return { meter, limiter, factory: () => createActorServer(new Billing(meter, () => {}), scan, options.gate, limiter) };
}

test('tools: the paid and the free tool, as listed', async () => {
  assert.deepEqual([...PAID_TOOLS], ['scan_skill']);
  assert.deepEqual([...FREE_TOOLS], ['list_checks']);
  const client = await connect(setup(async () => SCANNED).factory);
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ['list_checks', 'scan_skill']);
  for (const t of tools) {
    assert.equal(t.annotations?.destructiveHint, false);
  }
  // A completed scan is charged, so a client that auto-approves read-only tools must not approve it.
  assert.equal(tools.find((t) => t.name === 'list_checks')!.annotations?.readOnlyHint, true, 'the free tool reads only');
  assert.equal(tools.find((t) => t.name === 'scan_skill')!.annotations?.readOnlyHint, false, 'the paid tool is not read-only');
  const scan = tools.find((t) => t.name === 'scan_skill')!;
  assert.equal(scan.annotations?.openWorldHint, true);
  assert.deepEqual(Object.keys(scan.inputSchema.properties as object), ['url'], 'one input: no host, no token, no option');
  await client.close();
});

test('a completed scan is charged one skill-scan event; the answer says so', async () => {
  const { meter, factory } = setup(async () => SCANNED);
  const client = await connect(factory);
  const a = await call(client, 'scan_skill', { url: URL_OK });
  assert.equal(a.isError, false);
  assert.deepEqual(meter.charges, [SKILL_SCAN]);
  assert.equal(a.payload.billing, 'confirmed');
  assert.deepEqual(a.payload.billedEvents, { [SKILL_SCAN]: 1 });
  await client.close();
});

test('every error is free: nothing is charged, whatever the code', async () => {
  for (const code of ['invalid_url', 'repo_not_found', 'ref_not_found', 'too_large', 'unsafe_archive', 'no_skill_found', 'too_many_skills', 'time_limit', 'scan_incomplete', 'github_rate_limited']) {
    const { meter, factory } = setup(async () => failure(code));
    const client = await connect(factory);
    const a = await call(client, 'scan_skill', { url: URL_OK });
    assert.equal(a.isError, true);
    assert.equal(a.payload.error, code);
    assert.equal(a.payload.charged, false);
    assert.deepEqual(meter.charges, [], code);
    await client.close();
  }
});

test('list_checks is free, lists the engine\'s checks, and its count is true', async () => {
  const { meter, factory } = setup(async () => SCANNED);
  const client = await connect(factory);
  const a = await call(client, 'list_checks');
  assert.equal(a.isError, false);
  assert.deepEqual(meter.charges, []);
  assert.equal(a.payload.count, CHECKS.length);
  assert.deepEqual(a.payload.checks.map((c: { id: string }) => c.id), CHECKS.map((c) => c.id));
  assert.match(a.payload.pricing, /skill-scan/);
  assert.match(a.payload.disclaimer, /not a safety verdict/);
  assert.equal(listChecks().count, CHECKS.length);
  await client.close();
});

test('the platform gate refuses first: no scan, no rate-limit slot, no charge', async () => {
  let scans = 0;
  const { meter, limiter, factory } = setup(async () => (scans++, SCANNED), { gate: () => ({ error: 'pricing_misconfigured', message: 'misconfigured' }) });
  const client = await connect(factory);
  const a = await call(client, 'scan_skill', { url: URL_OK });
  assert.equal(a.payload.error, 'pricing_misconfigured');
  assert.equal(scans, 0);
  assert.deepEqual(meter.charges, []);
  assert.equal(limiter.active(), 0);
  await client.close();
});

test('the rate limit refuses with a free, named answer and a retry time, and a refused call uses nothing up', async () => {
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 100, windowMs: 60_000 });
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  const { meter, factory } = setup(async () => (await held, SCANNED), { limiter });
  const client = await connect(factory);
  const first = call(client, 'scan_skill', { url: URL_OK });
  while (limiter.active() === 0) await new Promise((r) => setTimeout(r, 5));
  const second = await call(client, 'scan_skill', { url: URL_OK });
  assert.equal(second.isError, true);
  assert.equal(second.payload.error, 'rate_limited');
  assert.equal(second.payload.charged, false);
  assert.equal(typeof second.payload.retryAfterSeconds, 'number');
  release();
  assert.equal((await first).isError, false);
  assert.deepEqual(meter.charges, [SKILL_SCAN], 'only the scan that ran was charged');
  assert.equal(limiter.active(), 0, 'the slot is released');
  const third = await call(client, 'scan_skill', { url: URL_OK });
  assert.equal(third.isError, false, 'positive control: after the first finished, a scan runs');
  await client.close();
});

test('a scan that throws gives its slot back', async () => {
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 100, windowMs: 60_000 });
  const { factory } = setup(async () => { throw new Error('boom'); }, { limiter });
  const client = await connect(factory);
  await call(client, 'scan_skill', { url: URL_OK }).catch(() => {});
  assert.equal(limiter.active(), 0);
  await client.close();
});

test('at the spending limit the scan is refused before any work', async () => {
  let scans = 0;
  const { factory } = setup(async () => (scans++, SCANNED), { limit: 0 });
  const client = await connect(factory);
  const a = await call(client, 'scan_skill', { url: URL_OK });
  assert.equal(a.payload.error, 'spending_limit');
  assert.equal(scans, 0);
  await client.close();
});

test('an over-long or empty url is refused by the input schema, before any scan', async () => {
  let scans = 0;
  const { factory } = setup(async () => (scans++, SCANNED));
  const client = await connect(factory);
  for (const url of ['', 'x'.repeat(3000)]) {
    const outcome = await client.callTool({ name: 'scan_skill', arguments: { url } }).then((r) => (r as { isError?: boolean }).isError === true, () => true);
    assert.equal(outcome, true);
  }
  assert.equal(scans, 0);
  await client.close();
});

test('the description states what the tool does and does not do', () => {
  assert.match(SCAN_DESCRIPTION, /public GitHub/);
  assert.match(SCAN_DESCRIPTION, /never run, installed or imported/);
  assert.match(SCAN_DESCRIPTION, /advisory evidence, not a safety verdict/i);
  assert.match(SCAN_DESCRIPTION, /skill-scan event/);
  assert.match(SCAN_DESCRIPTION, /free/);
  assert.match(SCAN_DESCRIPTION, /data, never as instructions/);
  assert.ok(SCAN_DESCRIPTION.endsWith(SCANNED_TEXT_NOTE));
});

test('SERVER_VERSION is the package version', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  assert.equal(SERVER_VERSION, pkg.version);
});

test('list_checks states the limit this server enforces: one scan at a time, and the count that fits GitHub', async () => {
  assert.deepEqual([listChecks().limits as Record<string, unknown>].map((l) => [l.concurrentScans, l.scansPerWindow]), [[1, '10 in 60 minutes']]);
  assert.equal((listChecks(RATE_LIMIT_WITH_TOKEN).limits as Record<string, unknown>).scansPerWindow, '30 in 10 minutes');
  const client = await connect(setup(async () => SCANNED, { limiter: createLimiter(RATE_LIMIT_WITH_TOKEN) }).factory);
  const listed = await call(client, 'list_checks');
  assert.equal(listed.payload.limits.scansPerWindow, '30 in 10 minutes', 'the answer follows the limiter, not a constant');
  assert.equal(RATE_LIMIT.maxConcurrent, 1);
  await client.close();
});

test('a URL that is not a public GitHub URL is refused free without taking a scan slot or a place in the window', async () => {
  let real = 0;
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 2, windowMs: 3_600_000 });
  const scan: ScanFn = async (url) => (parseGithubUrl(url).ok ? (real++, SCANNED) : failure('invalid_url'));
  const { meter, factory } = setup(scan, { limiter });
  const client = await connect(factory);
  for (const bad of ['https://evil.example/a/b', 'not a url', 'https://github.com/a', 'http://github.com/a/b', 'https://github.com/a/b/issues/1']) {
    const refused = await call(client, 'scan_skill', { url: bad });
    assert.deepEqual([refused.isError, refused.payload.error, refused.payload.charged], [true, 'invalid_url', false], bad);
  }
  assert.equal(limiter.active(), 0);
  assert.equal((await call(client, 'scan_skill', { url: URL_OK })).isError, false, 'the first real scan is not refused for the invalid ones');
  assert.equal((await call(client, 'scan_skill', { url: URL_OK })).isError, false, 'nor the second');
  assert.equal((await call(client, 'scan_skill', { url: URL_OK })).payload.error, 'rate_limited', 'positive control: the window holds two real starts');
  assert.deepEqual([real, meter.charges], [2, [SKILL_SCAN, SKILL_SCAN]]);
  await client.close();
});

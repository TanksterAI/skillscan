// The outer watchdog (a scan always answers, free, whatever it is stuck on), and the rate limit's
// window when billing refuses a call before any work.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { skillScan, type ScanEnv } from '../src/scan.ts';
import { extractTarball } from '../src/archive.ts';
import { Billing } from '../src/billing.ts';
import { createLimiter } from '../src/limiter.ts';
import { createActorServer, type ScanFn } from '../src/tools.ts';
import { SCANNED, call, connect, recordingMeter } from './helpers.ts';
import { SKILL_MD, repoTgz } from './tar.ts';
import { FakeGithub } from './fake-github.ts';

const github = await new FakeGithub().start();
github.add({ owner: 'acme', name: 'widgets', commits: 3, firstCommit: '2022-02-02T00:00:00Z', ownerCreated: '2015-03-01T00:00:00Z', stars: 1, forks: 0, ownerType: 'User', tarball: repoTgz({ 'SKILL.md': SKILL_MD }), refs: [] });
const tmp = mkdtempSync(join(tmpdir(), 'skill-scan-watchdog-'));
after(async () => {
  await github.stop();
  rmSync(tmp, { recursive: true, force: true });
});

const URL_OK = 'https://github.com/acme/widgets';
const never = () => new Promise<never>(() => {});
const scan = (over: Partial<ScanEnv>) => skillScan(URL_OK, { endpoints: github.endpoints, tmpRoot: tmp, ...over });
const timedOut = async (answer: ReturnType<typeof skillScan>) => {
  const { isError, payload } = await answer;
  assert.deepEqual([isError, payload.error, payload.charged], [true, 'time_limit', false], JSON.stringify(payload).slice(0, 300));
};

test('a scanner that never answers ends as a free time_limit, and the temporary directory is removed', { timeout: 5000 }, async () => {
  await timedOut(scan({ engine: never, deadlineMs: 500, watchdogGraceMs: 100 }));
  assert.deepEqual(readdirSync(tmp), []);
});

test('a removal that never finishes does not hold back the watchdog answer', { timeout: 5000 }, async () => {
  const removeDir = (dir: string) => {
    rmSync(dir, { recursive: true, force: true });
    return never();
  };
  await timedOut(scan({ engine: never, removeDir, deadlineMs: 500, watchdogGraceMs: 100 }));
});

test('a request that ignores its abort signal ends as a free time_limit, and the signal was aborted', { timeout: 5000 }, async () => {
  let seen: AbortSignal | undefined;
  const hung = ((_url: unknown, init?: RequestInit) => ((seen = init?.signal ?? undefined), never())) as typeof fetch;
  await timedOut(scan({ fetch: hung, deadlineMs: 200, watchdogGraceMs: 100 }));
  assert.equal(seen?.aborted, true);
});

test('a download that arrives after the watchdog fired creates no temporary directory and runs no scanner', { timeout: 5000 }, async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  let engineRuns = 0;
  const late = (async (url: URL, init?: RequestInit) => {
    await gate;
    return fetch(url, { ...init, signal: null });
  }) as unknown as typeof fetch;
  await timedOut(scan({ fetch: late, engine: async () => (engineRuns++, { ok: true, reports: [] }), deadlineMs: 100, watchdogGraceMs: 50 }));
  release();
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(engineRuns, 0);
  assert.deepEqual(readdirSync(tmp), []);
});

test('a result finished after the watchdog fired, while still cleaning up, is answered as time_limit and not charged', { timeout: 10_000 }, async () => {
  // The scan's own cleanup is held until the watchdog starts its own, and finishes first, so the
  // scan's answer settles before the watchdog's.
  let finishOwn!: () => void;
  let removals = 0;
  const removeDir = (dir: string) => {
    rmSync(dir, { recursive: true, force: true });
    if (++removals === 1) return new Promise<void>((resolve) => (finishOwn = resolve));
    finishOwn();
    return new Promise<void>((resolve) => setTimeout(resolve, 100));
  };
  await timedOut(scan({ engine: async () => ({ ok: false, error: 'engine_error', message: 'x' }), removeDir, deadlineMs: 3000, watchdogGraceMs: 100 }));
  assert.equal(removals, 2, 'positive control: the watchdog fired while the scan was still cleaning up');
});

test('extraction writes nothing once the scan has been stopped', async () => {
  const dest = join(tmp, 'stopped');
  const stop = new AbortController();
  stop.abort();
  await assert.rejects(extractTarball(repoTgz({ 'SKILL.md': SKILL_MD }), dest, undefined, stop.signal), { name: 'AbortError' });
  assert.deepEqual(readdirSync(tmp), []);
});

test('cancel gives back both the slot and the place in the window, once', () => {
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 1, windowMs: 1000 }, () => 0);
  const first = limiter.tryAcquire();
  assert.ok(first.ok);
  first.cancel();
  first.cancel();
  first.release();
  assert.equal(limiter.active(), 0);
  const second = limiter.tryAcquire();
  assert.ok(second.ok);
  second.release();
  assert.equal(limiter.tryAcquire().ok, false);
});

test('a scan refused by billing before any work does not use up a place in the rate-limit window', async () => {
  let scans = 0;
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 1, windowMs: 3_600_000 });
  const run: ScanFn = async () => (scans++, SCANNED);
  const server = (budget: number) => {
    const meter = recordingMeter(budget);
    return () => createActorServer(new Billing(meter, () => {}), run, undefined, limiter);
  };
  const broke = await connect(server(0));
  for (let i = 0; i < 3; i++) assert.equal((await call(broke, 'scan_skill', { url: URL_OK })).payload.error, 'spending_limit');
  assert.equal(limiter.active(), 0);
  const paid = await connect(server(Infinity));
  assert.equal((await call(paid, 'scan_skill', { url: URL_OK })).isError, false, 'the one place is still free');
  assert.equal((await call(paid, 'scan_skill', { url: URL_OK })).payload.error, 'rate_limited', 'positive control: a scan that ran does use it');
  assert.equal(scans, 1);
  await broke.close();
  await paid.close();
});

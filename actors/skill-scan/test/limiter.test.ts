// The per-run rate limit: how many scans may run at once, and how many may start in a window.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RATE_LIMIT, RATE_LIMIT_WITH_TOKEN, createLimiter, rateLimitFor } from '../src/limiter.ts';

const options = { maxConcurrent: 2, perWindow: 3, windowMs: 1000 };

test('the documented limits: one scan at a time; ten an hour without a GitHub token, sixty an hour with one', () => {
  assert.deepEqual(RATE_LIMIT, { maxConcurrent: 1, perWindow: 10, windowMs: 60 * 60 * 1000 });
  assert.deepEqual(RATE_LIMIT_WITH_TOKEN, { maxConcurrent: 1, perWindow: 60, windowMs: 60 * 60 * 1000 });
  assert.equal(rateLimitFor(false), RATE_LIMIT);
  assert.equal(rateLimitFor(true), RATE_LIMIT_WITH_TOKEN);
});

test('the unauthenticated limit fits GitHub: about 5 requests a scan against 60 an hour per address', () => {
  const REQUESTS_PER_SCAN = 5;
  assert.ok((RATE_LIMIT.perWindow * REQUESTS_PER_SCAN * 3_600_000) / RATE_LIMIT.windowMs <= 60, 'the limit never asks GitHub for more than an address is given');
  assert.ok((RATE_LIMIT_WITH_TOKEN.perWindow * REQUESTS_PER_SCAN * 3_600_000) / RATE_LIMIT_WITH_TOKEN.windowMs <= 5000);
  assert.ok(RATE_LIMIT_WITH_TOKEN.perWindow / RATE_LIMIT_WITH_TOKEN.windowMs > RATE_LIMIT.perWindow / RATE_LIMIT.windowMs, 'a token allows more');
  // The token is shared by every run of the Actor and no run sees another's use, so one run may take
  // only a small part of it: at least ten busy runs must fit in the token's hour.
  const perRunPerHour = (RATE_LIMIT_WITH_TOKEN.perWindow * REQUESTS_PER_SCAN * 3_600_000) / RATE_LIMIT_WITH_TOKEN.windowMs;
  assert.ok(perRunPerHour * 10 <= 5000, `${perRunPerHour} requests an hour per run: ten runs at once stay within the token's 5,000`);
});

test('a limiter says which limit it enforces', () => {
  assert.equal(createLimiter().limit, RATE_LIMIT);
  assert.equal(createLimiter(options).limit, options);
});

test('with the real limits, a second scan is refused while one runs, and the tenth start in an hour is the last', () => {
  let now = 0;
  const limiter = createLimiter(RATE_LIMIT, () => now);
  const first = limiter.tryAcquire() as { ok: true; release(): void };
  const second = limiter.tryAcquire();
  assert.deepEqual([second.ok, (second as { reason?: string }).reason], [false, 'concurrency']);
  first.release();
  for (let i = 1; i < RATE_LIMIT.perWindow; i++) {
    now += 1000;
    const got = limiter.tryAcquire() as { ok: true; release(): void };
    assert.equal(got.ok, true, `start ${i + 1}`);
    got.release();
  }
  const eleventh = limiter.tryAcquire();
  assert.deepEqual([eleventh.ok, (eleventh as { reason?: string }).reason], [false, 'rate']);
  assert.ok((eleventh as { retryAfterSeconds: number }).retryAfterSeconds > 3000, 'it says to wait most of an hour');
  now = RATE_LIMIT.windowMs;
  assert.equal(limiter.tryAcquire().ok, true, 'the first start has left the window');
});

test('two scans may run at once; a third waits until one ends', () => {
  const limiter = createLimiter({ ...options, perWindow: 100 }, () => 0);
  const a = limiter.tryAcquire();
  const b = limiter.tryAcquire();
  assert.equal(a.ok && b.ok, true);
  const c = limiter.tryAcquire();
  assert.equal(c.ok, false);
  assert.equal((c as { reason: string }).reason, 'concurrency');
  assert.equal(limiter.active(), 2);
  (a as { release(): void }).release();
  assert.equal(limiter.tryAcquire().ok, true);
});

test('a release counts once, however many times it is called', () => {
  const limiter = createLimiter({ ...options, perWindow: 100 }, () => 0);
  const a = limiter.tryAcquire() as { ok: true; release(): void };
  const b = limiter.tryAcquire() as { ok: true; release(): void };
  a.release();
  a.release();
  a.release();
  assert.equal(limiter.active(), 1);
  b.release();
  assert.equal(limiter.active(), 0);
});

test('a cancel after a release, or a second cancel, takes no other start out of the window', () => {
  const limiter = createLimiter({ ...options, perWindow: 2 }, () => 0);
  const a = limiter.tryAcquire() as { ok: true; release(): void; cancel(): void };
  a.release();
  a.cancel();
  assert.equal(limiter.active(), 0);
  const b = limiter.tryAcquire() as { ok: true; cancel(): void };
  b.cancel();
  const c = limiter.tryAcquire() as { ok: true; release(): void };
  b.cancel();
  assert.equal(limiter.active(), 1);
  c.release();
  assert.equal(limiter.tryAcquire().ok, false, 'a and c still count');
});

test('only perWindow scans may start in a window, and the refusal says when to retry', () => {
  let now = 0;
  const limiter = createLimiter({ maxConcurrent: 10, perWindow: 3, windowMs: 1000 }, () => now);
  for (let i = 0; i < 3; i++) {
    now = i * 100;
    const got = limiter.tryAcquire();
    assert.equal(got.ok, true);
    (got as { release(): void }).release();
  }
  now = 500;
  const refused = limiter.tryAcquire();
  assert.equal(refused.ok, false);
  assert.deepEqual([(refused as { reason: string }).reason, (refused as { retryAfterSeconds: number }).retryAfterSeconds], ['rate', 1]);
  now = 1000;
  assert.equal(limiter.tryAcquire().ok, true, 'the first start has left the window');
});

test('a refused attempt does not use up the window, and does not hold a slot', () => {
  let now = 0;
  const limiter = createLimiter({ maxConcurrent: 1, perWindow: 5, windowMs: 1000 }, () => now);
  const first = limiter.tryAcquire() as { ok: true; release(): void };
  for (let i = 0; i < 20; i++) assert.equal(limiter.tryAcquire().ok, false);
  first.release();
  for (let i = 0; i < 4; i++) {
    const g = limiter.tryAcquire();
    assert.equal(g.ok, true, `start ${i + 2} of 5`);
    (g as { release(): void }).release();
  }
  assert.equal(limiter.tryAcquire().ok, false, 'the sixth start in the window');
});

// The per-run rate limit: how many scans may run at once, and how many may start in a window.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RATE_LIMIT, createLimiter } from '../src/limiter.ts';

const options = { maxConcurrent: 2, perWindow: 3, windowMs: 1000 };

test('the documented limits', () => {
  assert.deepEqual(RATE_LIMIT, { maxConcurrent: 2, perWindow: 30, windowMs: 10 * 60 * 1000 });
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

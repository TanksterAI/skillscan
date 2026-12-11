// The per-run rate limit on scans. A Standby run serves one caller's agents, but an agent in a loop
// could still start scans faster than GitHub's unauthenticated API (60 requests an hour per address)
// or this container can serve them. The limit is on starts, so a refused attempt costs nothing and
// uses up nothing: at most `maxConcurrent` scans at once, and at most `perWindow` starts in any
// `windowMs`. A refusal is free and says when to retry.

export interface RateLimit {
  maxConcurrent: number;
  perWindow: number;
  windowMs: number;
}

/** What one run allows: two scans at once, thirty in ten minutes. */
export const RATE_LIMIT: RateLimit = { maxConcurrent: 2, perWindow: 30, windowMs: 10 * 60 * 1000 };

export type Acquired = { ok: true; release: () => void } | { ok: false; reason: 'concurrency' | 'rate'; retryAfterSeconds: number };

export interface Limiter {
  tryAcquire(): Acquired;
  active(): number;
}

export function createLimiter(limit: RateLimit = RATE_LIMIT, now: () => number = Date.now): Limiter {
  let active = 0;
  const starts: number[] = [];
  return {
    active: () => active,
    tryAcquire() {
      const t = now();
      while (starts.length > 0 && starts[0]! <= t - limit.windowMs) starts.shift();
      if (active >= limit.maxConcurrent) return { ok: false, reason: 'concurrency', retryAfterSeconds: 5 };
      if (starts.length >= limit.perWindow) return { ok: false, reason: 'rate', retryAfterSeconds: Math.max(1, Math.ceil((starts[0]! + limit.windowMs - t) / 1000)) };
      starts.push(t);
      active++;
      let released = false;
      return {
        ok: true,
        release: () => {
          if (released) return;
          released = true;
          active--;
        },
      };
    },
  };
}

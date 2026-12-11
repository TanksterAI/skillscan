// The per-run rate limit on scans. A Standby run serves one caller's agents, but an agent in a loop
// could still start scans faster than GitHub's API allows (60 requests an hour per address without a
// token, 5,000 an hour with one) or this container can serve them. The limit is on starts, so a
// refused attempt costs nothing and uses up nothing: at most `maxConcurrent` scans at once, and at
// most `perWindow` starts in any `windowMs`. A refusal is free and says when to retry.
//
// One scan at a time is also the memory rule: a scan holds the download, its expansion and a scanner
// thread with a capped heap, and a hostile repository is the input this Actor exists for, so two
// of them at once must never be able to share one small container.

export interface RateLimit {
  maxConcurrent: number;
  perWindow: number;
  windowMs: number;
}

/**
 * What one run allows without a GitHub token: one scan at a time, ten in an hour. A scan makes about
 * five GitHub API requests and an address gets 60 an hour, so ten scans use at most 50 of them.
 */
export const RATE_LIMIT: RateLimit = { maxConcurrent: 1, perWindow: 10, windowMs: 60 * 60 * 1000 };

/** What one run allows with a GitHub token (5,000 requests an hour): one scan at a time, thirty in ten minutes. */
export const RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 1, perWindow: 30, windowMs: 10 * 60 * 1000 };

/** The limit that fits the GitHub access the run has. */
export const rateLimitFor = (hasToken: boolean): RateLimit => (hasToken ? RATE_LIMIT_WITH_TOKEN : RATE_LIMIT);

export type Acquired = { ok: true; release: () => void } | { ok: false; reason: 'concurrency' | 'rate'; retryAfterSeconds: number };

export interface Limiter {
  /** The limit it enforces, so a refusal and list_checks can say what it is. */
  readonly limit: RateLimit;
  tryAcquire(): Acquired;
  active(): number;
}

export function createLimiter(limit: RateLimit = RATE_LIMIT, now: () => number = Date.now): Limiter {
  let active = 0;
  const starts: number[] = [];
  return {
    limit,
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

// The rate limit on scans, one per process: every request of a Standby run shares it, and it is the
// only limit the Actor can enforce, because separate runs are separate containers with no shared
// state. A Standby run serves one caller's agents, but an agent in a loop could still start scans
// faster than GitHub's API allows (60 requests an hour per address without a token, 5,000 an hour with
// one) or this container can serve them. The limit is on starts, so a refused attempt costs nothing
// and uses up nothing: at most `maxConcurrent` scans at once, and at most `perWindow` starts in any
// `windowMs`. A refusal is free and says when to retry, and a call billing refuses before any work
// gives its start back.
//
// A publisher's GitHub token is shared by every customer's run, and no run can see another's use of
// it. So the with-token figure is sized for many runs at once, not for one: each run may use about a
// twentieth of the token's hour (about 300 of 5,000 requests), and when more runs than that are busy
// together GitHub answers the surplus with its own limit, which is a free `github_rate_limited`.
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

/**
 * What one run allows with a GitHub token: one scan at a time, sixty in an hour, which is about 300
 * of the token's 5,000 requests an hour. The token is shared by every run of the Actor, so this is
 * per run, and about sixteen busy runs together use the whole token.
 */
export const RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 1, perWindow: 60, windowMs: 60 * 60 * 1000 };

/** The limit that fits the GitHub access the run has. */
export const rateLimitFor = (hasToken: boolean): RateLimit => (hasToken ? RATE_LIMIT_WITH_TOKEN : RATE_LIMIT);

export type Acquired = {
  ok: true;
  /** Frees the slot; the start still counts in the window. */
  release: () => void;
  /** Frees the slot and takes the start out of the window: for a call refused before any work. */
  cancel: () => void;
} | { ok: false; reason: 'concurrency' | 'rate'; retryAfterSeconds: number };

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
        release() {
          if (released) return;
          released = true;
          active--;
        },
        cancel() {
          if (!released) {
            released = true;
            active--;
            const i = starts.lastIndexOf(t);
            if (i !== -1) starts.splice(i, 1);
          }
        },
      };
    },
  };
}

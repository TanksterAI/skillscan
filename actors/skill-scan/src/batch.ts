// A batch run: started from the input form, the API or a schedule (anything but Standby). It scans
// each URL in turn and writes one dataset item per URL:
// - a successful scan's item is written first and charged after, in one call the Apify SDK makes,
//   `Actor.pushData(item, 'skill-scan')`: it writes the item within the run's spending limit, then
//   charges the event (SDK 3.7.2 pushDataAndCharge). That is the order docs.apify.com's
//   pay-per-event page asks for: "Charge for results after they're saved and available for users."
//   If the charge then fails, the user has the item free: the trade-off Apify documents;
// - every other outcome is a free item with `error`, `message` and `charged: false`.
// Before each scan the run's remaining budget is read, so at the spending limit the remaining URLs
// are not contacted: each gets a free `spending_limit` item. A write that fails is logged and the run
// goes on with the next URL.
import { SKILL_SCAN, type ChargeOutcome, type GateRefusal, type Log, type ToolAnswer } from './billing.ts';
import { displayUrl } from './github.ts';

/** At most this many URLs per run: one run stays short, and each scan is charged on its own. */
export const MAX_URLS = 5;

export interface BatchDeps {
  /** How many more `skill-scan` events the run's limit allows (the SDK's ChargingManager). */
  remaining: () => number;
  /** The platform's fail-closed pricing check (paidToolGate), before every scan. */
  gate: () => GateRefusal | undefined;
  scan: (url: unknown) => Promise<ToolAnswer>;
  /** Writes a free item (no event). */
  push: (item: Record<string, unknown>) => Promise<void>;
  /** Writes an item, then charges `event` for it (Actor.pushData(item, event)). */
  pushCharged: (item: Record<string, unknown>, event: string) => Promise<ChargeOutcome>;
  log: Log;
}

export interface BatchResult {
  /** False when the input was invalid or the pricing misconfigured (main.ts then fails the run). */
  ok: boolean;
  /** Scans the SDK reported as charged. */
  charged: number;
  /** Scans written as billable that the SDK did not bill (a run that is not pay-per-event). */
  uncharged: number;
  /** Free items written. */
  free: number;
  /** Items whose write failed (a billable one may still have been written and charged). */
  failedWrites: number;
}

const free = (url: unknown, error: string, message: string): Record<string, unknown> => ({ url: displayUrl(url), status: 'error', error, message, charged: false });

/** The URLs of a run's input, or why they are refused. */
function parseUrls(input: unknown): { ok: true; urls: string[] } | { ok: false; message: string } {
  const urls = (input as { urls?: unknown } | null)?.urls;
  if (!Array.isArray(urls) || urls.length === 0) return { ok: false, message: `urls must be a list of 1 to ${MAX_URLS} public GitHub repository or folder URLs.` };
  if (urls.length > MAX_URLS) return { ok: false, message: `urls has ${urls.length} entries; at most ${MAX_URLS} are scanned per run. Split them over several runs.` };
  if (!urls.every((u) => typeof u === 'string')) return { ok: false, message: 'every entry of urls must be a string.' };
  if (new Set(urls).size !== urls.length) return { ok: false, message: 'urls lists the same URL more than once.' };
  return { ok: true, urls };
}

const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export async function runBatch(input: unknown, deps: BatchDeps): Promise<BatchResult> {
  const result: BatchResult = { ok: true, charged: 0, uncharged: 0, free: 0, failedWrites: 0 };
  const writeFree = async (item: Record<string, unknown>): Promise<void> => {
    try {
      await deps.push(item);
      result.free++;
    } catch (error) {
      result.failedWrites++;
      deps.log(`The free item for ${String(item.url)} could not be written: ${reason(error)}`);
    }
  };

  const parsedUrls = parseUrls(input);
  if (!parsedUrls.ok) {
    await writeFree(free(null, 'invalid_input', `${parsedUrls.message} Nothing was sent and nothing was charged.`));
    return { ...result, ok: false };
  }
  const { urls } = parsedUrls;
  for (const url of urls) {
    const refused = deps.gate();
    if (refused) {
      result.ok = false;
      await writeFree(free(url, refused.error, refused.message));
      continue;
    }
    // NaN (an unreadable budget) refuses too.
    if (!(deps.remaining() >= 1)) {
      await writeFree(free(url, 'spending_limit', `Not scanned: this run's spending limit allows no more "${SKILL_SCAN}" events, and nothing was charged for this URL. A new run has its own limit.`));
      continue;
    }
    const answer = await deps.scan(url);
    if (answer.isError) {
      await writeFree({ ...answer.payload, url: displayUrl(url), charged: false });
      continue;
    }
    try {
      const outcome = await deps.pushCharged(answer.payload, SKILL_SCAN);
      if (outcome.chargedCount > 0) result.charged++;
      else result.uncharged++;
    } catch (error) {
      result.failedWrites++;
      deps.log(`The item for ${displayUrl(url)} failed to be written or charged (${reason(error)}). It may have been written and charged: check the run's dataset and charges.`);
    }
  }
  return result;
}

// Pay-per-event billing for the Actor's paid scans (a batch run's scans and the Standby tool's), taken
// from the Tankster mcp-readiness Actor (src/billing.ts), the reference for this pattern.
//
// Each paid scan goes through Billing.metered:
//   1. it reserves one event before any work, so a run at its spending limit refuses the call
//      instead of doing it unpaid, and two overlapping calls cannot both take the last event;
//   2. it runs the work;
//   3. it charges the event only when the answer is a success (a tool error is never charged), and
//      waits for the platform to confirm the charge, at most CHARGE_TIMEOUT_MS;
//   4. it releases the reservation as soon as the charge has started (the meter counts it from then
//      on), or when the work ends without one.
// Once a charge has been sent, the report is always delivered. If the charge fails, is not confirmed
// within CHARGE_TIMEOUT_MS, or bills fewer events than reserved, the answer says
// `billing: "unconfirmed"` and carries the `charge_unconfirmed` notice, and `billedEvents` lists only
// the charges Apify confirmed. The Apify SDK (3.7.2) counts a charge against the run's limit before
// its API call and never takes it back, and the call may have reached Apify even when its answer did
// not, so withholding the report would make the user pay twice for one report. The notice never says
// the scan was not charged and never asks for a retry. Only when no charge request was sent (the
// budget could not be read, or the meter threw before sending) is the scan refused, uncharged, as
// `billing_unavailable`. The approach is the Tankster mcp-readiness Actor's
// (src/billing.ts). A batch run writes first and lets the SDK charge after
// (batch.ts); this is the Standby tool's path.
//
// The reservation check and the reservation are one synchronous step (no await between them), so
// Node's event loop makes them atomic. A Meter must count a charge synchronously when charge() is
// called (the Apify SDK's ChargingManager does, before its first await), so handing the event from
// the reservation to the meter leaves no moment where it is counted twice or not at all.
/** An answer: a success (charged) or an error (never charged), with its JSON payload. */
export interface ToolAnswer {
  isError: boolean;
  payload: Record<string, unknown>;
}

/** The one paid event. Must match `.actor/pay_per_event.json` and the event set up in Apify Console. */
export const SKILL_SCAN = 'skill-scan';

/**
 * Apify's synthetic per-item event. Apify adds it to a new pay-per-event Actor and charges it for
 * every item written to the default dataset (docs.apify.com, "Pay-per-event pricing model",
 * synthetic events). This Actor's error items are free, so the event must be removed in Console.
 */
export const DEFAULT_DATASET_ITEM_EVENT = 'apify-default-dataset-item';

export interface ChargeOutcome {
  /** How many events the platform billed (0 when the run is not pay-per-event, or past its limit). */
  chargedCount: number;
  /** Whether the run's spending limit allows no further event of this kind. */
  eventChargeLimitReached: boolean;
}

/** Something that knows the run's remaining budget and can charge an event. */
export interface Meter {
  /** How many more of `event` the run may be charged for (`Infinity` when unlimited). Synchronous. */
  remaining(event: string): number;
  /** Charges one `event`. Must count it against `remaining` synchronously, before it first awaits. */
  charge(event: string): Promise<ChargeOutcome>;
}

/**
 * Longest wait for the platform to confirm a charge. The SDK's API client is also set to give up
 * within about 4.5 s (API_CLIENT_OPTIONS). A report whose charge is not confirmed in time is still
 * delivered, with the charge_unconfirmed notice.
 */
export const CHARGE_TIMEOUT_MS = 6000;

/** The notice on a delivered report whose charge was sent but not confirmed in full. */
export const CHARGE_UNCONFIRMED = 'charge_unconfirmed';

/** How a sent charge ended: confirmed with a count, failed, or not confirmed within the timeout. */
type ChargeResult = { status: 'confirmed'; chargedCount: number } | { status: 'failed' } | { status: 'timeout' };

/**
 * Options for the SDK's Apify API client (main.ts creates its Actor with them, as
 * `storageClientOptions`). The client's defaults retry a failed request 8 times with backoff and
 * wait up to 360 s for each, so a charge during an Apify API incident would hang a tool call for
 * minutes. With these, one charge gives up within about 4.5 s: two attempts of 2 s and 250 ms
 * between them, inside CHARGE_TIMEOUT_MS.
 */
export const API_CLIENT_OPTIONS = { maxRetries: 1, minDelayBetweenRetriesMillis: 250, timeoutSecs: 2 } as const;

/** No billing (used by tests and by anything that runs the tools outside the platform's metering). */
export const UNMETERED: Meter = {
  remaining: () => Infinity,
  charge: async () => ({ chargedCount: 0, eventChargeLimitReached: false }),
};

/** The parts of the Apify SDK's `Actor` the meter uses. */
export interface ChargingActor {
  getChargingManager(): { calculateMaxEventChargeCountWithinLimit(eventName: string): number };
  charge(options: { eventName: string; count?: number }): Promise<{ chargedCount: number; eventChargeLimitReached: boolean }>;
}

/** A meter over the Apify SDK: the ChargingManager's budget, and `Actor.charge`. */
export function apifyMeter(actor: ChargingActor): Meter {
  return {
    remaining: (event) => actor.getChargingManager().calculateMaxEventChargeCountWithinLimit(event),
    async charge(event) {
      const { chargedCount, eventChargeLimitReached } = await actor.charge({ eventName: event, count: 1 });
      return { chargedCount, eventChargeLimitReached };
    },
  };
}

/** The run's pricing, as the SDK's ChargingManager reports it (getPricingInfo). */
export interface PricingInfo {
  isPayPerEvent: boolean;
  perEventPrices: Record<string, number | undefined>;
}

/**
 * What is wrong with the run's pricing for this Actor, if anything. On the platform, an event the
 * pricing does not list is charged at nothing and never limited (the SDK treats it as free), so a
 * misnamed event in Apify Console would give every scan away: paidToolGate refuses instead. A priced
 * `apify-default-dataset-item` event would charge for the free error items: refused too.
 */
export function pricingProblem(info: PricingInfo): string | undefined {
  if (!info.isPayPerEvent) return 'This run is not pay-per-event, so scans are not charged. Set up pay-per-event monetization in Apify Console.';
  const price = info.perEventPrices[SKILL_SCAN];
  if (price === undefined) {
    return `The run's pay-per-event pricing has no "${SKILL_SCAN}" event (it has: ${Object.keys(info.perEventPrices).join(', ') || 'none'}), so scans cannot be charged. Add the event in Apify Console with exactly this name.`;
  }
  if (!(price > 0)) return `The "${SKILL_SCAN}" event's price is ${price}: scans cannot be charged. Give it a positive price in Apify Console.`;
  const itemPrice = info.perEventPrices[DEFAULT_DATASET_ITEM_EVENT];
  if (itemPrice !== undefined && itemPrice !== 0) {
    return `The run's pricing has the "${DEFAULT_DATASET_ITEM_EVENT}" event at ${itemPrice}, which would charge for every dataset item, the free error items included. Remove that event in Apify Console.`;
  }
  return undefined;
}

/** Why the paid tools refuse before any work, when they do. */
export interface GateRefusal {
  error: 'pricing_misconfigured' | 'tenancy_misconfigured';
  message: string;
}

/**
 * The checks every paid call passes on the platform, failing closed:
 * - pricing: a pay-per-event run must price `skill-scan` above $0, and must not price
 *   `apify-default-dataset-item`. Otherwise the SDK treats the event as free and unlimited, and
 *   every scan would be given away, or the free error items would be charged. Read on every paid call
 *   (the first one included), not only at start. A run that is not pay-per-event at all (the
 *   owner testing before monetization) serves, with an alert.
 * - tenancy: the Actor is single-tenant, so the run belongs to the caller. A request from another
 *   Apify user (`X-Apify-User-ID` differs from the run's `APIFY_USER_ID`) means the Actor is set to
 *   multi-tenant, where the SDK's charges fail (they carry no request ID): refused.
 * Each problem raises one `alert` (the run's status message) the first time it is seen.
 * Off the platform (local runs and tests) nothing is gated.
 */
export function paidToolGate(options: { isAtHome: boolean; pricing: () => PricingInfo; runUserId: string | undefined; alert: (message: string) => void }): (callerUserId: string | undefined) => GateRefusal | undefined {
  const alerted = new Set<string>();
  const alertOnce = (message: string) => {
    if (alerted.has(message)) return;
    alerted.add(message);
    options.alert(message);
  };
  return (callerUserId) => {
    if (!options.isAtHome) return undefined;
    const pricing = options.pricing();
    const problem = pricingProblem(pricing);
    if (problem) {
      alertOnce(`PRICING MISCONFIGURED: ${problem}`);
      if (pricing.isPayPerEvent) {
        return {
          error: 'pricing_misconfigured',
          message: `This Actor's pricing is misconfigured by its publisher, so paid scans are refused: this call was not charged. ${problem} Retrying will not help until the publisher fixes it; list_checks still works.`,
        };
      }
    }
    if (callerUserId !== undefined && options.runUserId !== undefined && callerUserId !== options.runUserId) {
      alertOnce('TENANCY MISCONFIGURED: this Actor must run single-tenant (Settings → Server → Server tenancy). A multi-tenant run cannot charge its callers, so paid scans are refused.');
      return {
        error: 'tenancy_misconfigured',
        message: 'This Actor is set up as multi-tenant, which its billing does not support, so paid scans are refused: this call was not charged. Retrying will not help until the publisher fixes it; list_checks still works.',
      };
    }
    return undefined;
  };
}

export type Log = (message: string, data?: Record<string, unknown>) => void;

const defaultLog: Log = (message, data) => console.warn(message, data ?? '');

export type Refuse = (error: string, message: string) => ToolAnswer;

export class Billing {
  private readonly reserved = new Map<string, number>();
  private unbilledLogged = false;
  private readonly meter: Meter;
  private readonly log: Log;
  private readonly chargeTimeoutMs: number;

  constructor(meter: Meter, log: Log = defaultLog, options: { chargeTimeoutMs?: number } = {}) {
    this.meter = meter;
    this.log = log;
    this.chargeTimeoutMs = options.chargeTimeoutMs ?? CHARGE_TIMEOUT_MS;
  }

  /** Events reserved by calls still in progress. */
  inFlight(event: string): number {
    return this.reserved.get(event) ?? 0;
  }

  /**
   * Runs `work` as one paid `event`: refused (through `refuse`) when the run's budget cannot cover
   * it or cannot be read, charged only when its answer is a success, and returned once the charge
   * is confirmed or, when it was sent and not confirmed, with the charge_unconfirmed notice. When
   * the caller's `signal` has aborted by the time the work is done, nothing is charged. Which
   * cancellations abort it is the transport's doing (see tools.ts): a closed connection always, a
   * cancel message only on the 2026-07-28 protocol.
   */
  async metered(event: string, work: () => ToolAnswer | Promise<ToolAnswer>, refuse: Refuse, options: { signal?: AbortSignal } = {}): Promise<ToolAnswer> {
    // One synchronous step: read the budget, then reserve.
    const busy = this.inFlight(event);
    const available = this.meter.remaining(event) - busy;
    if (Number.isNaN(available)) {
      return refuse('billing_unavailable', "Apify's billing could not be read, so this scan was refused before any work: no charge was sent and nothing was charged.");
    }
    if (!(available >= 1)) {
      return refuse(
        'spending_limit',
        busy > 0
          ? `Another scan on this run is using the last of its spending limit. Retry in a moment: if that scan fails, its budget is freed. Nothing was charged for this call.`
          : `This run's spending limit is reached: it allows no more "${event}" events, and nothing was charged for this call. Further paid calls to this run are refused the same way; a new run (Apify starts one after this run stops) has its own limit. Your Apify account's monthly usage limit caps spending across runs. list_checks stays free.`,
      );
    }
    this.reserved.set(event, busy + 1);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      const left = this.inFlight(event) - 1;
      if (left > 0) this.reserved.set(event, left);
      else this.reserved.delete(event);
    };
    try {
      const answer = await work();
      if (answer.isError) return answer;
      // A caller that has gone (its connection closed, or it cancelled on a protocol where the cancel
      // reaches this call) will not receive the report, so it is not charged for it.
      if (options.signal?.aborted) return refuse('request_cancelled', 'The request was cancelled before the scan finished, so no charge was sent and nothing was charged.');
      // The meter counts the event as soon as charge() is called: the reservation hands over to it.
      let charging: Promise<ChargeOutcome>;
      try {
        charging = this.meter.charge(event);
      } catch (error) {
        this.log('Charging failed before any charge was sent; the scan was refused', { event, error: error instanceof Error ? error.message : String(error) });
        return refuse('billing_unavailable', "Apify's billing failed before this scan's charge could be sent, so its report is withheld: no charge was sent and nothing was charged.");
      }
      release();
      const result = await this.confirm(event, charging);
      const billed = result.status === 'confirmed' ? result.chargedCount : 0;
      const confirmed = result.status === 'confirmed' && result.chargedCount >= 1;
      const payload: Record<string, unknown> = { ...answer.payload, billing: confirmed ? 'confirmed' : 'unconfirmed', billedEvents: { [event]: billed } };
      if (!confirmed) {
        const state = result.status === 'confirmed' ? `billed ${result.chargedCount} of 1` : result.status === 'failed' ? 'failed' : 'not confirmed in time';
        payload.notice = CHARGE_UNCONFIRMED;
        payload.billingNotice = `Apify's billing could not confirm this scan's charge (${event}: ${state}). The report is delivered anyway, and billedEvents lists only the charges Apify confirmed. Check the run's charges in Apify Console to see what was billed. You already have this report, so there is no need to scan this server again to get it.`;
      }
      return { ...answer, payload };
    } finally {
      // Synchronous, so a cancelled or failed call cannot leave its reservation behind.
      release();
    }
  }

  /** Waits for a sent charge, at most chargeTimeoutMs, and says how it ended. */
  private async confirm(event: string, charging: Promise<ChargeOutcome>): Promise<ChargeResult> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), this.chargeTimeoutMs);
    });
    try {
      const outcome = await Promise.race([charging, timeout]);
      if (outcome === 'timeout') {
        this.log('Charging failed: the platform did not confirm the charge in time; the report is delivered with a notice', { event, timeoutMs: this.chargeTimeoutMs });
        charging.catch(() => {});
        return { status: 'timeout' };
      }
      if (outcome.chargedCount < 1 && !this.unbilledLogged) {
        this.unbilledLogged = true;
        this.log('A successful scan was not billed (is the Actor pay-per-event, with this event priced?)', { event });
      }
      return { status: 'confirmed', chargedCount: outcome.chargedCount };
    } catch (error) {
      this.log('Charging failed; the report is delivered with a notice', { event, error: error instanceof Error ? error.message : String(error) });
      return { status: 'failed' };
    } finally {
      clearTimeout(timer);
    }
  }
}

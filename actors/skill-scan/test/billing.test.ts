// Unit tests for the pay-per-event billing (the reference's, the Tankster mcp-readiness Actor, with this Actor's event): reserve before the work, charge only a successful
// answer, never charge an error, refuse at the run's spending limit, and stay correct when calls
// overlap. Every refusal has a positive control.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { API_CLIENT_OPTIONS, apifyMeter, Billing, CHARGE_TIMEOUT_MS, CHARGE_UNCONFIRMED, DEFAULT_DATASET_ITEM_EVENT, SKILL_SCAN, paidToolGate, pricingProblem, UNMETERED, type ChargeOutcome, type Meter, type ToolAnswer } from '../src/billing.ts';

const OK: ToolAnswer = { isError: false, payload: { ok: true } };
const TOOL_ERROR: ToolAnswer = { isError: true, payload: { error: 'not_tracked' } };

/** A meter with a budget of `limit` events, recording every charge, like the SDK's ChargingManager. */
function budgetMeter(limit: number, options: { chargeDelayMs?: number; failCharge?: boolean; chargedCount?: number } = {}) {
  const charges: string[] = [];
  const meter: Meter = {
    remaining: () => limit - charges.length,
    async charge(event): Promise<ChargeOutcome> {
      if (options.failCharge) throw new Error('platform unreachable');
      // The SDK counts the charge synchronously, then awaits the platform.
      charges.push(event);
      if (options.chargeDelayMs) await new Promise((r) => setTimeout(r, options.chargeDelayMs));
      return { chargedCount: options.chargedCount ?? 1, eventChargeLimitReached: limit - charges.length <= 0 };
    },
  };
  return { meter, charges };
}

/** A successful answer as metered delivers it: the work's payload, with how the charge went. */
function assertServed(answer: ToolAnswer, message?: string): void {
  assert.equal(answer.isError, false, message ?? JSON.stringify(answer.payload));
  assert.equal(answer.payload.ok, true, message ?? 'the work\'s own payload is delivered');
}

function refusal(error: string, message: string): ToolAnswer {
  return { isError: true, payload: { error, message } };
}

function quietBilling(meter: Meter) {
  const logged: Array<{ message: string; data?: Record<string, unknown> }> = [];
  const billing = new Billing(meter, (message, data) => logged.push({ message, ...(data ? { data } : {}) }));
  return { billing, logged };
}

test('a successful answer is charged exactly once, after the work', async () => {
  const { meter, charges } = budgetMeter(10);
  const { billing } = quietBilling(meter);
  const order: string[] = [];
  const answer = await billing.metered(
    SKILL_SCAN,
    () => {
      order.push(`work (charges so far: ${charges.length})`);
      return OK;
    },
    refusal,
  );
  assertServed(answer);
  assert.deepEqual(charges, [SKILL_SCAN]);
  assert.deepEqual(order, ['work (charges so far: 0)'], 'the charge comes after the work');
  assert.equal(billing.inFlight(SKILL_SCAN), 0, 'the reservation is released');
});

test('a tool error is never charged', async () => {
  const { meter, charges } = budgetMeter(10);
  const { billing } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => TOOL_ERROR, refusal);
  assert.deepEqual(answer, TOOL_ERROR);
  assert.deepEqual(charges, []);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('work that throws is not charged, the reservation is released, and the error propagates', async () => {
  const { meter, charges } = budgetMeter(1);
  const { billing } = quietBilling(meter);
  await assert.rejects(
    billing.metered(SKILL_SCAN, () => {
      throw new Error('boom');
    }, refusal),
    /boom/,
  );
  assert.deepEqual(charges, []);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
  // Positive control: the budget of one is still there.
  assertServed(await billing.metered(SKILL_SCAN, () => OK, refusal));
  assert.equal(charges.length, 1);
});

test('at the spending limit the call is refused before any work, and not charged', async () => {
  const { meter, charges } = budgetMeter(1);
  const { billing } = quietBilling(meter);
  assertServed(await billing.metered(SKILL_SCAN, () => OK, refusal), 'positive control: the one affordable call');
  let worked = false;
  const answer = await billing.metered(
    SKILL_SCAN,
    () => {
      worked = true;
      return OK;
    },
    refusal,
  );
  assert.equal(answer.isError, true);
  assert.equal(answer.payload.error, 'spending_limit');
  assert.match(String(answer.payload.message), /spending limit/i);
  assert.match(String(answer.payload.message), /skill-scan/);
  // Standby has no per-user cost setting (docs.apify.com, Server Actors): the message names none,
  // and says truthfully what a retry will and will not do.
  assert.doesNotMatch(String(answer.payload.message), /maximum cost per run in the Actor settings/i);
  assert.doesNotMatch(String(answer.payload.message), /Do not retry/i);
  assert.match(String(answer.payload.message), /this run/i, 'the limit is per run');
  assert.match(String(answer.payload.message), /new run/i, 'a later run has its own limit');
  assert.match(String(answer.payload.message), /usage limit/i, 'the account-wide cap is named');
  assert.equal(worked, false, 'no work is done for a refused call');
  assert.deepEqual(charges, [SKILL_SCAN], 'the refusal is not charged');
});

test('a zero, negative or unreadable budget refuses (fail closed)', async () => {
  for (const remaining of [0, -1, Number.NaN]) {
    const meter: Meter = { remaining: () => remaining, charge: async () => ({ chargedCount: 1, eventChargeLimitReached: false }) };
    const { billing } = quietBilling(meter);
    const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
    assert.equal(answer.isError, true, `remaining ${remaining}`);
  }
  // Positive control: an unlimited budget serves.
  const { billing } = quietBilling({ remaining: () => Infinity, charge: async () => ({ chargedCount: 1, eventChargeLimitReached: false }) });
  assertServed(await billing.metered(SKILL_SCAN, () => OK, refusal));
});

test('overlapping calls cannot both take the last event (the reservation is concurrency-safe)', async () => {
  const { meter, charges } = budgetMeter(1, { chargeDelayMs: 20 });
  const { billing } = quietBilling(meter);
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const slow = billing.metered(
    SKILL_SCAN,
    async () => {
      await gate;
      return OK;
    },
    refusal,
  );
  // While the first call is still working, its event is reserved: the second is refused.
  const second = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(second.isError, true);
  assert.equal(second.payload.error, 'spending_limit');
  assert.equal(billing.inFlight(SKILL_SCAN), 1);
  release();
  assertServed(await slow);
  assert.deepEqual(charges, [SKILL_SCAN], 'one event charged for a budget of one');
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('many concurrent calls never charge more than the budget', async () => {
  const { meter, charges } = budgetMeter(3, { chargeDelayMs: 5 });
  const { billing } = quietBilling(meter);
  const answers = await Promise.all(
    Array.from({ length: 12 }, (_, i) =>
      billing.metered(
        SKILL_SCAN,
        async () => {
          await new Promise((r) => setTimeout(r, i % 3));
          return OK;
        },
        refusal,
      ),
    ),
  );
  assert.equal(answers.filter((a) => !a.isError).length, 3, 'exactly the budget is served');
  assert.equal(charges.length, 3, 'and charged');
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('a finished call releases only its own reservation, not those of calls still working', async () => {
  const { meter, charges } = budgetMeter(2);
  const { billing } = quietBilling(meter);
  const gates: Array<() => void> = [];
  const gated = () =>
    billing.metered(SKILL_SCAN, async () => (await new Promise<void>((r) => gates.push(r)), OK), refusal);
  const first = gated();
  const second = gated();
  assert.equal(billing.inFlight(SKILL_SCAN), 2);
  gates[0]!();
  assertServed(await first);
  assert.equal(billing.inFlight(SKILL_SCAN), 1, 'the second call is still reserved');
  const third = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(third.isError, true, 'the budget of two is taken by the first (charged) and the second (reserved)');
  gates[1]!();
  assertServed(await second);
  assert.equal(charges.length, 2, 'never more than the budget');
});

test('the answer is returned only after its charge has finished', async () => {
  let finishCharge!: () => void;
  const meter: Meter = {
    remaining: () => 5,
    charge: () => new Promise<ChargeOutcome>((resolve) => (finishCharge = () => resolve({ chargedCount: 1, eventChargeLimitReached: false }))),
  };
  const { billing } = quietBilling(meter);
  let returned = false;
  const pending = billing.metered(SKILL_SCAN, () => OK, refusal).then((a) => ((returned = true), a));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(returned, false, 'still waiting for the platform to confirm the charge');
  finishCharge();
  assertServed(await pending);
  assert.equal(returned, true);
});

test('a reservation on one event does not block another event', async () => {
  const meter: Meter = { remaining: () => 1, charge: async () => ({ chargedCount: 1, eventChargeLimitReached: false }) };
  const { billing } = quietBilling(meter);
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const pending = billing.metered(SKILL_SCAN, async () => (await gate, OK), refusal);
  assert.equal(billing.inFlight(SKILL_SCAN), 1);
  assert.equal(billing.inFlight('other-event'), 0);
  assertServed(await billing.metered('other-event', () => OK, refusal), 'another event has its own budget');
  assert.equal((await billing.metered(SKILL_SCAN, () => OK, refusal)).isError, true, 'while the same event is still reserved');
  release();
  await pending;
});

test('a confirmed charge: the report is delivered, billed as confirmed, with no notice', async () => {
  const { meter } = budgetMeter(5);
  const { billing } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assertServed(answer);
  assert.equal(answer.payload.billing, 'confirmed');
  assert.deepEqual(answer.payload.billedEvents, { [SKILL_SCAN]: 1 });
  assert.equal(answer.payload.notice, undefined);
  assert.equal(answer.payload.billingNotice, undefined);
});

/** The notice a delivered report carries when a charge was sent but not confirmed. */
function assertUnconfirmed(answer: ToolAnswer, state: RegExp): void {
  assertServed(answer, 'a charge was sent, so the report is delivered, not withheld');
  assert.equal(answer.payload.billing, 'unconfirmed');
  assert.equal(answer.payload.notice, CHARGE_UNCONFIRMED);
  assert.equal(CHARGE_UNCONFIRMED, 'charge_unconfirmed');
  assert.deepEqual(answer.payload.billedEvents, { [SKILL_SCAN]: 0 }, 'only confirmed charges are listed as billed');
  const notice = String(answer.payload.billingNotice);
  assert.match(notice, /could not confirm/i);
  assert.match(notice, state);
  assert.match(notice, /check the run's charges/i);
  assert.doesNotMatch(notice, /not (been )?charged/i, 'never claims it was not charged');
  assert.doesNotMatch(notice, /retry/i, 'never tells the user to retry');
  assert.notEqual(answer.payload.error, 'billing_unavailable');
}

test('a charge that rejects after it was sent: the report is delivered with a charge_unconfirmed notice', async () => {
  const { meter } = budgetMeter(5, { failCharge: true });
  const { billing, logged } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assertUnconfirmed(answer, /skill-scan: failed/);
  assert.equal(logged.length, 1);
  assert.match(logged[0]!.message, /Charging failed/);
  assert.equal(logged[0]!.data?.event, SKILL_SCAN);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('a charge the platform does not confirm within 6 s: the report is delivered with the notice at the timeout', async () => {
  assert.equal(CHARGE_TIMEOUT_MS, 6000);
  const meter: Meter = { remaining: () => 5, charge: () => new Promise<ChargeOutcome>(() => {}) };
  const logged: string[] = [];
  const billing = new Billing(meter, (m) => logged.push(m));
  const started = Date.now();
  const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
  const took = Date.now() - started;
  assert.ok(took >= CHARGE_TIMEOUT_MS - 50 && took < CHARGE_TIMEOUT_MS + 2000, `answered at the timeout (${took} ms)`);
  assertUnconfirmed(answer, /skill-scan: not confirmed in time/);
  assert.match(logged[0] ?? '', /did not confirm/);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('a charge billed for fewer events than reserved: the report is delivered with the notice, listing what was billed', async () => {
  const { meter } = budgetMeter(5, { chargedCount: 0 });
  const { billing } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assertUnconfirmed(answer, /skill-scan: billed 0 of 1/);
});

test('no charge sent: an unreadable budget refuses before any work as billing_unavailable, uncharged', async () => {
  let worked = false;
  let charged = 0;
  const meter: Meter = { remaining: () => Number.NaN, charge: async () => (charged++, { chargedCount: 1, eventChargeLimitReached: false }) };
  const { billing } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => ((worked = true), OK), refusal);
  assert.equal(answer.isError, true);
  assert.equal(answer.payload.error, 'billing_unavailable');
  assert.match(String(answer.payload.message), /nothing was charged/);
  assert.equal(worked, false, 'no work for a refused call');
  assert.equal(charged, 0);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('no charge sent: a meter that throws before sending refuses the report as billing_unavailable, uncharged', async () => {
  const meter: Meter = {
    remaining: () => 5,
    charge: () => {
      throw new Error('the charging manager is not ready');
    },
  };
  const { billing, logged } = quietBilling(meter);
  const answer = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(answer.isError, true);
  assert.equal(answer.payload.error, 'billing_unavailable');
  assert.match(String(answer.payload.message), /no charge was sent/);
  assert.match(String(answer.payload.message), /nothing was charged/);
  assert.equal(answer.payload.ok, undefined, 'the report is not given away when nothing could be charged');
  assert.match(logged[0]?.message ?? '', /before any charge was sent/);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
});

test('a charge in flight is not counted twice: an overlapping call near the limit is served', async () => {
  // SDK-faithful: the ChargingManager counts a charge synchronously, then awaits the platform.
  const { meter, charges } = budgetMeter(2, { chargeDelayMs: 30 });
  const { billing } = quietBilling(meter);
  const first = billing.metered(SKILL_SCAN, () => OK, refusal);
  await new Promise((r) => setTimeout(r, 5)); // the first call is now awaiting its charge
  assert.equal(charges.length, 1, 'counted by the meter');
  const second = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assertServed(second, 'budget 2, one charged: the second check is affordable');
  assertServed(await first);
  assert.equal(charges.length, 2);
  const third = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(third.payload.error, 'spending_limit', 'and the third is refused');
});

test('a refusal while another check is still working says to retry shortly', async () => {
  const { meter } = budgetMeter(1);
  const { billing } = quietBilling(meter);
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const working = billing.metered(SKILL_SCAN, async () => (await gate, OK), refusal);
  const refused = await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(refused.payload.error, 'spending_limit');
  assert.match(String(refused.payload.message), /another scan/i);
  assert.match(String(refused.payload.message), /retry/i);
  release();
  await working;
});

test('a charge the platform did not bill is logged once, not on every call', async () => {
  const { meter } = budgetMeter(10, { chargedCount: 0 });
  const { billing, logged } = quietBilling(meter);
  await billing.metered(SKILL_SCAN, () => OK, refusal);
  await billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(logged.length, 1);
  assert.match(logged[0]!.message, /not billed/);
  // Positive control: a billed charge logs nothing.
  const billed = quietBilling(budgetMeter(10).meter);
  await billed.billing.metered(SKILL_SCAN, () => OK, refusal);
  assert.equal(billed.logged.length, 0);
});

test('the unmetered default serves everything and charges nothing', async () => {
  const billing = new Billing(UNMETERED);
  assertServed(await billing.metered(SKILL_SCAN, () => OK, refusal));
});

test('apifyMeter reads the remaining budget from the ChargingManager and charges through Actor.charge', async () => {
  const calls: unknown[] = [];
  const fakeActor = {
    getChargingManager: () => ({
      calculateMaxEventChargeCountWithinLimit: (event: string) => {
        calls.push(['remaining', event]);
        return 7;
      },
    }),
    charge: async (options: { eventName: string; count?: number }) => {
      calls.push(['charge', options]);
      return { chargedCount: 1, eventChargeLimitReached: false, chargeableWithinLimit: {} };
    },
  };
  const meter = apifyMeter(fakeActor);
  assert.equal(meter.remaining(SKILL_SCAN), 7);
  assert.deepEqual(await meter.charge(SKILL_SCAN), { chargedCount: 1, eventChargeLimitReached: false });
  assert.deepEqual(calls, [
    ['remaining', SKILL_SCAN],
    ['charge', { eventName: SKILL_SCAN, count: 1 }],
  ]);
});

test('pricingProblem flags a pay-per-event run whose pricing lacks the charged event, or prices it at nothing', () => {
  assert.match(pricingProblem({ isPayPerEvent: true, perEventPrices: { 'other-event': 0.01 } }) ?? '', /no "skill-scan" event \(it has: other-event\)/, 'names what Console has instead');
  assert.match(pricingProblem({ isPayPerEvent: true, perEventPrices: { skill_scan: 0.03 } }) ?? '', /skill-scan/, 'a near-miss name');
  assert.match(pricingProblem({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0 } }) ?? '', /price/i, 'priced at $0');
  assert.equal(pricingProblem({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03 } }), undefined, 'priced: fine');
  assert.match(pricingProblem({ isPayPerEvent: false, perEventPrices: {} }) ?? '', /not.*pay.per.event/i, 'not monetised: said so');
});

function gateFor(options: { isAtHome?: boolean; pricing?: { isPayPerEvent: boolean; perEventPrices: Record<string, number> }; runUserId?: string }) {
  const alerts: string[] = [];
  const gate = paidToolGate({
    isAtHome: options.isAtHome ?? true,
    pricing: () => options.pricing ?? { isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03 } },
    runUserId: options.runUserId ?? 'user-1',
    alert: (m) => alerts.push(m),
  });
  return { gate, alerts };
}

test('on the platform, a pay-per-event run whose event is misnamed refuses paid tools and alerts, instead of serving free', () => {
  const { gate, alerts } = gateFor({ pricing: { isPayPerEvent: true, perEventPrices: { 'Skill scan': 0.03 } } });
  const first = gate('user-1');
  assert.equal(first?.error, 'pricing_misconfigured');
  assert.match(first!.message, /not charged/i);
  assert.match(first!.message, /list_checks/);
  assert.equal(gate('user-1')?.error, 'pricing_misconfigured', 'every paid call, not only the first');
  assert.equal(alerts.length, 1, 'one loud alert, not one per call');
  assert.match(alerts[0]!, /skill-scan/);
  // Positive controls: correct pricing serves; a run that is not pay-per-event (the owner testing
  // before monetization) serves, with an alert; local runs are never gated.
  assert.equal(gateFor({}).gate('user-1'), undefined);
  const unmonetised = gateFor({ pricing: { isPayPerEvent: false, perEventPrices: {} } });
  assert.equal(unmonetised.gate('user-1'), undefined);
  assert.equal(unmonetised.alerts.length, 1);
  assert.equal(gateFor({ isAtHome: false, pricing: { isPayPerEvent: true, perEventPrices: {} } }).gate(undefined), undefined);
});

test('the pricing is read on the first paid call, not only at start', () => {
  let prices: Record<string, number> = { [SKILL_SCAN]: 0.03 };
  const alerts: string[] = [];
  const gate = paidToolGate({ isAtHome: true, pricing: () => ({ isPayPerEvent: true, perEventPrices: prices }), runUserId: 'u', alert: (m) => alerts.push(m) });
  prices = {};
  assert.equal(gate('u')?.error, 'pricing_misconfigured');
});

test('a request from another Apify user than the run\'s owner (multi-tenant) refuses paid tools and alerts', () => {
  const { gate, alerts } = gateFor({ runUserId: 'creator' });
  const refused = gate('someone-else');
  assert.equal(refused?.error, 'tenancy_misconfigured');
  assert.match(refused!.message, /not charged/i);
  assert.equal(alerts.length, 1);
  assert.match(alerts[0]!, /single-tenant/i);
  // Positive controls: the run's own user is served; a request without the header is served.
  assert.equal(gateFor({ runUserId: 'u' }).gate('u'), undefined);
  assert.equal(gateFor({ runUserId: 'u' }).gate(undefined), undefined);
});

test('the SDK\'s API client gives up on a charge before the charge timeout, so an abandoned charge is not completed later', async () => {
  const { Actor } = await import('apify');
  const actor = new Actor({ storageClientOptions: API_CLIENT_OPTIONS });
  const http = (actor as unknown as { apifyClient: { httpClient: { maxRetries: number; minDelayBetweenRetriesMillis: number; timeoutMillis: number } } }).apifyClient.httpClient;
  assert.equal(http.maxRetries, API_CLIENT_OPTIONS.maxRetries);
  assert.equal(http.timeoutMillis, API_CLIENT_OPTIONS.timeoutSecs * 1000);
  // Worst case: every attempt times out, with the (doubling) delays between them.
  let worst = 0;
  for (let attempt = 0; attempt <= http.maxRetries; attempt++) worst += http.timeoutMillis + (attempt > 0 ? http.minDelayBetweenRetriesMillis * 2 ** (attempt - 1) : 0);
  assert.ok(worst < CHARGE_TIMEOUT_MS, `the client's worst case (${worst} ms) is inside the charge timeout (${CHARGE_TIMEOUT_MS} ms)`);
  // The default client would retry for minutes.
  const plain = (new Actor() as unknown as { apifyClient: { httpClient: { maxRetries: number } } }).apifyClient.httpClient;
  assert.ok(plain.maxRetries > API_CLIENT_OPTIONS.maxRetries);
});

test('pricingProblem refuses a priced apify-default-dataset-item event, which would charge for the free error items', () => {
  const problem = pricingProblem({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03, [DEFAULT_DATASET_ITEM_EVENT]: 0.001 } });
  assert.match(problem ?? '', /apify-default-dataset-item/);
  assert.match(problem ?? '', /Remove that event/);
  assert.equal(DEFAULT_DATASET_ITEM_EVENT, 'apify-default-dataset-item', 'the name docs.apify.com gives the synthetic event');
  // Positive controls: removed, or priced at $0, is fine; the start event is fine.
  assert.equal(pricingProblem({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03, 'apify-actor-start': 0.00005 } }), undefined);
  assert.equal(pricingProblem({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03, [DEFAULT_DATASET_ITEM_EVENT]: 0 } }), undefined);
});

test('on the platform, a priced dataset-item event refuses paid scans (pricing_misconfigured) and alerts once', () => {
  const alerts: string[] = [];
  const gate = paidToolGate({ isAtHome: true, pricing: () => ({ isPayPerEvent: true, perEventPrices: { [SKILL_SCAN]: 0.03, [DEFAULT_DATASET_ITEM_EVENT]: 0.002 } }), runUserId: 'u', alert: (m) => alerts.push(m) });
  assert.equal(gate('u')?.error, 'pricing_misconfigured');
  assert.equal(gate('u')?.error, 'pricing_misconfigured');
  assert.equal(alerts.length, 1);
  assert.match(alerts[0]!, /apify-default-dataset-item/);
});

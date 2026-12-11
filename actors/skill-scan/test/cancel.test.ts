// A scan whose caller has gone is not charged: the report has nowhere to go.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Billing, SKILL_SCAN, type ToolAnswer } from '../src/billing.ts';
import { recordingMeter } from './helpers.ts';

const OK: ToolAnswer = { isError: false, payload: { ok: true } };
const refusal = (error: string, message: string): ToolAnswer => ({ isError: true, payload: { status: 'error', error, message, charged: false } });

test('a caller that cancelled before the work finished is not charged, and its reservation is released', async () => {
  const meter = recordingMeter(10);
  const billing = new Billing(meter, () => {});
  const controller = new AbortController();
  const answer = await billing.metered(SKILL_SCAN, () => (controller.abort(), OK), refusal, { signal: controller.signal });
  assert.equal(answer.isError, true);
  assert.equal((answer.payload as Record<string, unknown>).error, 'request_cancelled');
  assert.deepEqual(meter.charges, []);
  assert.equal(billing.inFlight(SKILL_SCAN), 0);
  // Positive controls: a signal that has not aborted, and no signal, are charged as before.
  assert.equal((await billing.metered(SKILL_SCAN, () => OK, refusal, { signal: new AbortController().signal })).isError, false);
  assert.equal((await billing.metered(SKILL_SCAN, () => OK, refusal)).isError, false);
  assert.deepEqual(meter.charges, [SKILL_SCAN, SKILL_SCAN]);
});

test('work that has failed is not charged whether or not the caller is still there', async () => {
  const meter = recordingMeter(10);
  const billing = new Billing(meter, () => {});
  const failed: ToolAnswer = { isError: true, payload: { error: 'x' } };
  assert.deepEqual(await billing.metered(SKILL_SCAN, () => failed, refusal, { signal: new AbortController().signal }), failed);
  assert.deepEqual(meter.charges, []);
});

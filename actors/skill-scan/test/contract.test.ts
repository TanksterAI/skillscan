// The tool definitions a client sees: the scanned text note, the output schemas, the version, as the
// real MCP client reads them in both protocol eras.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Billing, SKILL_SCAN, type ToolAnswer } from '../src/billing.ts';
import { createActorServer, OUTPUT_SCHEMAS, SCAN_DESCRIPTION, SERVER_VERSION, type ScanFn } from '../src/tools.ts';
import { SCANNED_TEXT_NOTE } from '../src/untrusted.ts';
import { SCANNED, call, connect, ERAS, recordingMeter } from './helpers.ts';

function serverFor(scan: ScanFn) {
  const meter = recordingMeter();
  return () => createActorServer(new Billing(meter, () => {}), scan);
}

test('the scan schema accepts a full item, keeps extra fields, and refuses a malformed one', () => {
  const parsed = OUTPUT_SCHEMAS.scan_skill.parse({ ...SCANNED.payload, billing: 'confirmed' }) as Record<string, unknown>;
  assert.equal(parsed.billing, 'confirmed', 'extra fields pass through');
  const bad = (patch: Record<string, unknown>) => OUTPUT_SCHEMAS.scan_skill.safeParse({ ...SCANNED.payload, ...patch }).success;
  assert.equal(bad({}), true, 'positive control');
  assert.equal(bad({ status: 'error' }), false);
  assert.equal(bad({ skills: 'none' }), false);
  assert.equal(bad({ summary: { text: 'x' } }), false);
  assert.equal(OUTPUT_SCHEMAS.scan_skill.safeParse({ url: 'u' }).success, false);
  assert.equal(OUTPUT_SCHEMAS.list_checks.safeParse({ count: 1, checks: [{ id: 'a', name: 'b' }] }).success, true);
  assert.equal(OUTPUT_SCHEMAS.list_checks.safeParse({ count: 1 }).success, false);
});

test('tools/list advertises both output schemas, the note reaches the client, and initialize reports SERVER_VERSION', async () => {
  for (const era of ERAS) {
    const client = await connect(serverFor(async () => SCANNED), era);
    const { tools } = await client.listTools();
    const scan = tools.find((t) => t.name === 'scan_skill')!;
    const checks = tools.find((t) => t.name === 'list_checks')!;
    assert.ok(scan.outputSchema && checks.outputSchema);
    assert.deepEqual([...(scan.outputSchema.required as string[])].sort(), ['dataNote', 'disclaimer', 'event', 'provenance', 'repo', 'skills', 'status', 'summary', 'url']);
    assert.deepEqual([...(checks.outputSchema.required as string[])].sort(), ['checks', 'count']);
    assert.equal(scan.description, SCAN_DESCRIPTION);
    assert.ok(scan.description?.endsWith(SCANNED_TEXT_NOTE), 'the note reaches the client');
    assert.equal(client.getServerVersion()?.version, SERVER_VERSION);
    await client.close();
  }
});

test('a scan as the billing wraps it comes back, with a charge that is not confirmed too', async () => {
  for (const era of ERAS) {
    const unconfirmed = { remaining: () => Infinity, charge: () => new Promise<never>(() => {}) };
    const server = () => createActorServer(new Billing(unconfirmed, () => {}, { chargeTimeoutMs: 50 }), async () => SCANNED);
    const client = await connect(server, era);
    const a = await call(client, 'scan_skill', { url: 'https://github.com/acme/widgets' });
    assert.equal(a.isError, false, JSON.stringify(a.payload).slice(0, 300));
    assert.equal(a.payload.billing, 'unconfirmed');
    assert.equal(a.payload.notice, 'charge_unconfirmed');
    assert.equal(a.payload.status, 'scanned');
    await client.close();

    const confirmed = await connect(serverFor(async () => SCANNED), era);
    const b = await call(confirmed, 'scan_skill', { url: 'https://github.com/acme/widgets' });
    assert.deepEqual(b.payload.billedEvents, { [SKILL_SCAN]: 1 });
    await confirmed.close();
  }
});

test('a success the output schema refuses is not passed on as a success', async () => {
  const malformed: ToolAnswer = { isError: false, payload: { url: 'https://github.com/acme/widgets', status: 'scanned' } };
  const client = await connect(serverFor(async () => malformed));
  const outcome = await client.callTool({ name: 'scan_skill', arguments: { url: 'https://github.com/acme/widgets' } }).then(
    (r) => ({ rejected: false, isError: (r as { isError?: boolean }).isError === true }),
    () => ({ rejected: true, isError: false }),
  );
  assert.ok(outcome.rejected || outcome.isError);
  await client.close();
});

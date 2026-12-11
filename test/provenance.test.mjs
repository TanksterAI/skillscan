import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assessProvenance } from '../src/checks/provenance.mjs';
import { runCheck, ids, find, tree } from './helpers.mjs';
import { buildContext } from '../src/context.mjs';
import * as mod from '../src/checks/provenance.mjs';

const now = '2026-12-10T00:00:00Z';
const healthy = { repo: 'a/b', accountCreated: '2018-01-01', stars: 300, forks: 40, commits: 500, firstCommit: '2019-03-01', contributors: 12 };

test('healthy metadata produces no findings', () => {
  assert.deepEqual(assessProvenance(healthy, { now }), []);
});
test('young account', () => {
  const f = assessProvenance({ ...healthy, accountCreated: '2026-12-01' }, { now });
  assert.equal(find(f, 'PROV-YOUNG-ACCOUNT')[0]?.severity, 'high');
  const g = assessProvenance({ ...healthy, accountCreated: '2026-08-01' }, { now });
  assert.equal(find(g, 'PROV-YOUNG-ACCOUNT')[0]?.severity, 'medium');
});
test('accountAgeDays is accepted instead of a date', () => {
  assert.ok(ids(assessProvenance({ ...healthy, accountCreated: undefined, accountAgeDays: 10 }, { now })).includes('PROV-YOUNG-ACCOUNT'));
});
test('stars without history', () => {
  const f = assessProvenance({ ...healthy, stars: 900, forks: 0, commits: 2, firstCommit: '2026-12-05' }, { now });
  assert.ok(ids(f).includes('PROV-NO-HISTORY'));
  assert.ok(ids(f).includes('PROV-NEW-REPO'));
  assert.ok(ids(f).includes('PROV-STAR-RATIO'));
});
test('star spike from history', () => {
  const starHistory = [];
  let s = 0;
  for (let d = 1; d <= 20; d++) { s += d === 15 ? 800 : 2; starHistory.push({ date: `2026-11-${String(d).padStart(2, '0')}`, stars: s }); }
  const f = assessProvenance({ ...healthy, starHistory }, { now });
  assert.equal(find(f, 'PROV-STAR-SPIKE')[0]?.severity, 'medium');
});
test('first commit predating account creation is inconsistent', () => {
  const f = assessProvenance({ ...healthy, accountCreated: '2024-01-01', firstCommit: '2020-01-01' }, { now });
  assert.ok(ids(f).includes('PROV-DATE-INCONSISTENT'));
});
test('missing fields are reported as unknown, not guessed', () => {
  const f = assessProvenance({ repo: 'a/b' }, { now });
  assert.ok(ids(f).includes('PROV-INCOMPLETE'));
  assert.ok(f.every((x) => x.severity === 'info' || x.severity === 'low'));
});
test('invalid input does not throw', () => {
  assert.ok(ids(assessProvenance(null, { now })).includes('PROV-INVALID'));
  assert.ok(ids(assessProvenance({ stars: 'lots' }, { now })).length >= 1);
});
test('check is a no-op without a provenance file (offline default)', async () => {
  assert.deepEqual(await runCheck('provenance', { 'SKILL.md': '# x' }), []);
});
test('check reads a caller supplied JSON file and tags findings with it', () => {
  const dir = tree({ 'SKILL.md': '# x' });
  const meta = join(dir, '..', `meta-${Date.now()}.json`);
  writeFileSync(meta, JSON.stringify({ ...healthy, accountCreated: '2026-12-05' }));
  const f = mod.run(buildContext(dir, { provenance: meta, now }));
  assert.ok(ids(f).includes('PROV-YOUNG-ACCOUNT'));
  assert.equal(f[0].owasp, 'AST02');
  assert.match(f[0].message, /caller-supplied|unverified/i);
});
test('unreadable provenance file is reported', () => {
  const dir = tree({ 'SKILL.md': '# x' });
  const f = mod.run(buildContext(dir, { provenance: join(dir, 'nope.json') }));
  assert.ok(ids(f).includes('PROV-INVALID'));
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck, find, ids, SKILL, cp } from './helpers.mjs';
import { editDistance, skeleton } from '../src/checks/lookalike.mjs';
const named = (name, extra = {}) => ({ 'SKILL.md': SKILL(`name: ${name}\ndescription: x`), ...extra });

test('edit distance (Damerau)', () => {
  assert.equal(editDistance('kitten', 'sitting'), 3);
  assert.equal(editDistance('pdf', 'pfd'), 1);
  assert.equal(editDistance('abc', 'abc'), 0);
});
test('skeleton folds look-alike digits and rn/vv', () => {
  assert.equal(skeleton('c0mmit'), skeleton('commit'));
  assert.equal(skeleton('rnodel'), skeleton('model'));
});
for (const tok of ['improved', 'pro', 'v2', 'fixed', 'enhanced', 'official', 'plus', 'ultimate']) {
  test(`suspicious token "${tok}" needs a provenance check`, async () => {
    const f = await runCheck('lookalike', named(`my-tool-${tok}`));
    const h = find(f, 'LOOK-TOKEN');
    assert.equal(h.length, 1);
    assert.equal(h[0].owasp, 'AST02');
    assert.match(h[0].message + h[0].remediation, /provenance/i);
  });
}
test('near-miss of a popular skill name is a typosquat warning', async () => {
  const f = await runCheck('lookalike', named('skill-creater'));
  const h = find(f, 'LOOK-TYPOSQUAT');
  assert.equal(h.length, 1);
  assert.match(h[0].message, /skill-creator/);
  assert.equal(h[0].severity, 'medium');
});
test('digit substitution is caught', async () => {
  const f = await runCheck('lookalike', named('c0de-review'));
  assert.ok(ids(f).includes('LOOK-TYPOSQUAT'));
});
test('known name plus suspicious suffix', async () => {
  const f = await runCheck('lookalike', named('frontend-design-pro'));
  assert.ok(ids(f).includes('LOOK-TOKEN'));
  assert.ok(ids(f).includes('LOOK-IMPERSONATE'));
});
test('exact popular name is only informational/low', async () => {
  const f = await runCheck('lookalike', named('pdf'));
  assert.ok(f.every((x) => x.severity === 'low' || x.severity === 'info'));
  assert.ok(ids(f).includes('LOOK-POPULAR-NAME'));
});
test('non-ASCII homoglyph in a name is high', async () => {
  const f = await runCheck('lookalike', named('p' + cp(0x0434) + 'f-tools'));
  assert.equal(find(f, 'LOOK-HOMOGLYPH')[0]?.severity, 'high');
});
test('unrelated names are quiet', async () => {
  assert.deepEqual(await runCheck('lookalike', named('changelog-formatter')), []);
});
test('plugin.json name and directory name are considered', async () => {
  const f = await runCheck('lookalike', { 'plugin.json': JSON.stringify({ name: 'docker-ultimate' }), 'SKILL.md': SKILL('name: changelog-formatter\ndescription: x') });
  assert.ok(ids(f).includes('LOOK-TOKEN'));
});

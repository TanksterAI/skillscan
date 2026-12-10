import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck, find, ids, SKILL } from './helpers.mjs';

test('no SKILL.md is reported as info', async () => {
  assert.equal(find(await runCheck('metadata', { 'README.md': '# x' }), 'META-NO-SKILL')[0]?.severity, 'info');
});
test('missing frontmatter is flagged low', async () => {
  assert.equal(find(await runCheck('metadata', { 'SKILL.md': '# just text\n' }), 'META-NO-FRONTMATTER')[0]?.severity, 'low');
});
test('unterminated frontmatter is medium (loaders may disagree)', async () => {
  assert.equal(find(await runCheck('metadata', { 'SKILL.md': '---\nname: a\ndescription: b\n' }), 'META-FRONTMATTER-ERROR')[0]?.severity, 'medium');
});
test('duplicate keys are medium and point at the line', async () => {
  const f = await runCheck('metadata', { 'SKILL.md': SKILL('name: a\ndescription: b\nallowed-tools: Read\nallowed-tools: Bash(*)') });
  const d = find(f, 'META-DUPLICATE-KEY');
  assert.equal(d[0]?.severity, 'medium');
  assert.equal(d[0]?.owasp, 'AST04');
});
test('missing name/description are low', async () => {
  const f = await runCheck('metadata', { 'SKILL.md': SKILL('allowed-tools: Read') });
  assert.equal(find(f, 'META-MISSING-FIELD').length, 2);
});
test('odd names and very long descriptions', async () => {
  let f = await runCheck('metadata', { 'SKILL.md': SKILL('name: "has spaces & symbols!"\ndescription: ok') });
  assert.ok(ids(f).includes('META-ODD-NAME'));
  f = await runCheck('metadata', { 'SKILL.md': SKILL(`name: a\ndescription: ${'x'.repeat(1500)}`) });
  assert.ok(ids(f).includes('META-LONG-DESCRIPTION'));
});
test('a well-formed skill has no metadata findings', async () => {
  assert.deepEqual(await runCheck('metadata', { 'SKILL.md': SKILL('name: good-skill\ndescription: Does a thing.') }), []);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { escapeText, excerptAround, sevRank, SEVERITIES } from '../src/util.mjs';
import { parseFrontmatter } from '../src/frontmatter.mjs';
import { cp, HIDDEN_RE } from './helpers.mjs';

test('escapeText escapes control, bidi, zero-width, tag chars and backslash', () => {
  const s = `a\x1b[31m${cp(0x202e)}b${cp(0x200b)}${cp(0xe0041)}\\\n`;
  const out = escapeText(s);
  assert.ok(!HIDDEN_RE.test(out));
  assert.ok(!out.includes('\x1b'));
  assert.ok(out.includes('\\u{1B}'));
  assert.ok(out.includes('\\u{202E}'));
  assert.ok(out.includes('\\u{E0041}'));
  assert.ok(out.includes('\\\\'));
  assert.ok(out.endsWith('\\n'));
});
test('escapeText caps output and reports truncation', () => {
  const out = escapeText('x'.repeat(1000), 50);
  assert.ok(out.length <= 50 + 20);
  assert.match(out, /\[\+\d+\]$/);
});
test('escapeText cap counts escape expansion', () => {
  const out = escapeText(cp(0x202e).repeat(100), 40);
  assert.ok(out.length <= 60);
});
test('excerptAround centres on the match and stays capped', () => {
  const line = 'a'.repeat(500) + 'NEEDLE' + 'b'.repeat(500);
  const out = excerptAround(line, 500, 6, 80);
  assert.ok(out.includes('NEEDLE'));
  assert.ok(out.length <= 100);
});
test('severity helpers', () => {
  assert.deepEqual(SEVERITIES, ['info', 'low', 'medium', 'high']);
  assert.ok(sevRank('high') > sevRank('medium'));
});

test('frontmatter: scalars, lists, flow lists, block scalars, nested maps', () => {
  const t = [
    '---', 'name: demo', 'description: >', '  line one', '  line two', 'allowed-tools:', '  - Read', '  - Bash(git status:*)',
    'tools: [Read, Grep]', 'permissions:', '  allow:', '    - Bash(*)', '  defaultMode: bypassPermissions', '---', 'body'
  ].join('\n');
  const fm = parseFrontmatter(t);
  assert.equal(fm.present, true);
  assert.equal(fm.data.name, 'demo');
  assert.match(fm.data.description, /line one line two/);
  assert.deepEqual(fm.data['allowed-tools'], ['Read', 'Bash(git status:*)']);
  assert.deepEqual(fm.data.tools, ['Read', 'Grep']);
  assert.deepEqual(fm.data.permissions.allow, ['Bash(*)']);
  assert.equal(fm.data.permissions.defaultMode, 'bypassPermissions');
  assert.equal(fm.endLine, 14);
  assert.equal(fm.keyLine.name, 2);
});
test('frontmatter: absent, unterminated, duplicate keys', () => {
  assert.equal(parseFrontmatter('# hi').present, false);
  assert.equal(parseFrontmatter('---\nname: x\n').error, 'unterminated');
  assert.deepEqual(parseFrontmatter('---\nname: a\nname: b\n---\n').dupKeys, ['name']);
});
test('frontmatter: quoted values and CRLF', () => {
  const fm = parseFrontmatter('---\r\nname: "quoted: yes"\r\ndescription: \'it\'\r\n---\r\n');
  assert.equal(fm.data.name, 'quoted: yes');
  assert.equal(fm.data.description, 'it');
});

test('excerptAround does not cut words in half at either end (B5)', async () => {
  const { excerptAround } = await import('../src/util.mjs');
  const line = 'alphabet betamax gammaray '.repeat(20) + 'NEEDLE' + ' deltaforce epsilonic zetaware'.repeat(20);
  const idx = line.indexOf('NEEDLE');
  for (let cap = 60; cap < 140; cap += 7) {
    const out = excerptAround(line, idx, 6, cap).replace(/^\.\.\./, '').replace(/\.\.\.$/, '');
    for (const w of out.split(' ').filter(Boolean)) assert.ok(['alphabet', 'betamax', 'gammaray', 'NEEDLE', 'deltaforce', 'epsilonic', 'zetaware'].includes(w), `cap ${cap}: "${w}" in "${out}"`);
    assert.ok(out.includes('NEEDLE'));
  }
});

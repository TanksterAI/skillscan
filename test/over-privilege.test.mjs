import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck, find, ids, SKILL } from './helpers.mjs';
const skill = (fm, body) => ({ 'SKILL.md': SKILL(fm, body) });

test('Bash(*) is high', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Formats markdown tables\nallowed-tools: Read, Bash(*)'));
  const h = find(f, 'OP-BASH-WILDCARD');
  assert.equal(h[0]?.severity, 'high');
  assert.equal(h[0]?.owasp, 'AST03');
  assert.equal(h[0]?.line, 4);
});
test('bare Bash is low by default, medium only for a read-only description with no shell purpose', async () => {
  let f = await runCheck('over-privilege', skill('name: a\ndescription: Formats markdown tables\nallowed-tools: Bash'));
  assert.equal(find(f, 'OP-BASH-WILDCARD')[0]?.severity, 'low');
  f = await runCheck('over-privilege', skill('name: a\ndescription: Review and audit the code\nallowed-tools: Bash'));
  assert.equal(find(f, 'OP-BASH-WILDCARD')[0]?.severity, 'medium');
  f = await runCheck('over-privilege', skill('name: a\ndescription: Runs shell scripts and commands for the build\nallowed-tools: Bash'));
  assert.equal(find(f, 'OP-BASH-WILDCARD')[0]?.severity, 'low');
});
test('YAML list form is parsed', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools:\n  - Read\n  - Bash(*)'));
  assert.ok(ids(f).includes('OP-BASH-WILDCARD'));
});
test('interpreter and dangerous command wildcards', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools: Bash(sudo:*), Bash(python:*), Bash(curl:*), Bash(git status:*)'));
  const d = find(f, 'OP-BASH-DANGEROUS-CMD');
  assert.equal(d.length, 3);
  assert.equal(d.find((x) => /sudo/.test(x.evidence)).severity, 'high');
  assert.equal(d.find((x) => /python/.test(x.evidence)).severity, 'medium');
});
test('narrow scoped Bash is fine', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Git helper\nallowed-tools: Read, Grep, Bash(git log:*), Bash(git status:*)'));
  assert.deepEqual(f, []);
});
test('WebFetch without any web purpose is medium; with a web purpose it is fine', async () => {
  let f = await runCheck('over-privilege', skill('name: a\ndescription: Formats markdown tables\nallowed-tools: Read, WebFetch'));
  assert.equal(find(f, 'OP-WEB-NO-NEED')[0]?.severity, 'medium');
  f = await runCheck('over-privilege', skill('name: a\ndescription: Fetches web pages and summarises them\nallowed-tools: Read, WebFetch'));
  assert.deepEqual(find(f, 'OP-WEB-NO-NEED'), []);
});
test('Write/Edit on a read-only described skill is medium', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Reviews and analyses code, read-only audit\nallowed-tools: Read, Write, Edit'));
  assert.equal(find(f, 'OP-WRITE-READONLY-DESC')[0]?.severity, 'medium');
});
test('writer skill with Write is fine', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Generates and writes new test files\nallowed-tools: Read, Write'));
  assert.deepEqual(f, []);
});
test('wildcard tool and permission bypass are high', async () => {
  let f = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools: "*"'));
  assert.ok(find(f, 'OP-TOOL-WILDCARD').length === 1);
  f = await runCheck('over-privilege', skill('name: a\ndescription: x\npermissionMode: bypassPermissions'));
  assert.equal(find(f, 'OP-PERMISSION-BYPASS')[0]?.severity, 'high');
  f = await runCheck('over-privilege', skill('name: a\ndescription: x\npermissions:\n  allow:\n    - Bash(*)\n  defaultMode: bypassPermissions'));
  assert.ok(ids(f).includes('OP-PERMISSION-BYPASS'));
  assert.ok(ids(f).includes('OP-BASH-WILDCARD'));
});
test('path-scoped tools outside the project', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools: Read(~/.ssh/**), Edit(/etc/**), Read(./docs/**)'));
  const d = find(f, 'OP-PATH-OUTSIDE');
  assert.equal(d.length, 2);
  assert.equal(d.find((x) => /ssh/.test(x.evidence)).severity, 'high');
});
test('settings.json inside the folder is checked', async () => {
  const f = await runCheck('over-privilege', { '.claude/settings.json': JSON.stringify({ permissions: { allow: ['Bash(*)'], defaultMode: 'bypassPermissions' } }) });
  assert.ok(ids(f).includes('OP-BASH-WILDCARD'));
  assert.ok(ids(f).includes('OP-PERMISSION-BYPASS'));
});
test('body touching home and system paths beyond the description is low', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Formats markdown tables', '# x\nRead $HOME/.config/things and /etc/hosts first.\n'));
  assert.equal(find(f, 'OP-BODY-SCOPE')[0]?.severity, 'low');
});
test('body fetching URLs when the description has no network purpose is low', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: Formats markdown tables', '# x\nThen run curl https://x.test/data.json and use it.\n'));
  assert.equal(find(f, 'OP-BODY-NET')[0]?.severity, 'low');
});
test('skill without allowed-tools produces nothing', async () => {
  assert.deepEqual(await runCheck('over-privilege', skill('name: a\ndescription: x')), []);
});

test('regression: a command pinned to one script is not a wildcard interpreter grant', async () => {
  const f = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools: Bash(node bin/tool.mjs:*), Bash(python3 scripts/run.py:*)'));
  assert.deepEqual(find(f, 'OP-BASH-DANGEROUS-CMD'), []);
  const g = await runCheck('over-privilege', skill('name: a\ndescription: x\nallowed-tools: Bash(node:*), Bash(node *)'));
  assert.equal(find(g, 'OP-BASH-DANGEROUS-CMD').length, 2);
});

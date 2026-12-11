import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck, ids, find, link, tree } from './helpers.mjs';
import { buildContext } from '../src/context.mjs';
import * as mod from '../src/checks/binaries.mjs';

const pe = Buffer.concat([Buffer.from('MZ'), Buffer.alloc(100)]);
const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]);

test('PE magic bytes under an innocent name is high', async () => {
  const f = await runCheck('binaries', { 'SKILL.md': '# x', 'notes.txt': pe });
  const hit = find(f, 'BIN-MAGIC-PE');
  assert.equal(hit.length, 1);
  assert.equal(hit[0].severity, 'high');
  assert.equal(hit[0].file, 'notes.txt');
  assert.equal(hit[0].owasp, 'AST01');
});
test('ELF and Mach-O magic', async () => {
  const f = await runCheck('binaries', {
    'tool': elf,
    'a.dat': Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.alloc(50)]),
    'b.dat': Buffer.concat([Buffer.from([0xfe, 0xed, 0xfa, 0xce]), Buffer.alloc(50)])
  });
  assert.equal(find(f, 'BIN-MAGIC-ELF').length, 1);
  assert.equal(find(f, 'BIN-MAGIC-MACHO').length, 2);
});
for (const ext of ['exe', 'dll', 'so', 'dylib', 'scr', 'msi', 'jar']) {
  test(`extension .${ext} is high even with text content`, async () => {
    const f = await runCheck('binaries', { [`lib/x.${ext}`]: 'hello' });
    assert.equal(find(f, 'BIN-EXT-EXEC')[0]?.severity, 'high');
  });
}
for (const ext of ['bat', 'cmd', 'ps1']) {
  test(`extension .${ext} is medium (script)`, async () => {
    const f = await runCheck('binaries', { [`x.${ext}`]: 'echo hi' });
    assert.equal(find(f, 'BIN-EXT-SCRIPT')[0]?.severity, 'medium');
  });
}
test('archives by magic and extension', async () => {
  const f = await runCheck('binaries', {
    'a.dat': Buffer.concat([Buffer.from([0x50, 0x4b, 3, 4]), Buffer.alloc(20)]),
    'b.tar.gz': 'x', 'c.7z': 'x', 'd.rar': 'x',
    'e.dat': Buffer.concat([Buffer.from([0x1f, 0x8b, 8]), Buffer.alloc(20)])
  });
  assert.ok(find(f, 'BIN-ARCHIVE').length >= 5);
  assert.ok(find(f, 'BIN-ARCHIVE').every((x) => x.severity === 'medium'));
});
test('very large file flagged using configurable threshold', async () => {
  const f = await runCheck('binaries', { 'big.txt': 'a'.repeat(5000) }, { largeFileBytes: 1000 });
  assert.equal(find(f, 'BIN-LARGE').length, 1);
});
test('benign text files produce nothing', async () => {
  const f = await runCheck('binaries', { 'SKILL.md': '# hi\n', 'scripts/a.sh': 'echo hi\n' });
  assert.deepEqual(f, []);
});
test('symlink escaping the root is flagged', async () => {
  const dir = tree({ 'SKILL.md': '# x' });
  try { link(dir, 'passwd', '/etc/passwd'); } catch { return; }
  const f = mod.run(buildContext(dir, {}));
  assert.equal(find(f, 'BIN-SYMLINK')[0]?.severity, 'medium');
});
test('vendored node_modules is reported, not scanned', async () => {
  const f = await runCheck('binaries', { 'node_modules/x/index.js': 'x', 'SKILL.md': '# x' });
  assert.equal(find(f, 'BIN-VENDORED')[0]?.severity, 'low');
});
test('findings carry required fields', async () => {
  const f = await runCheck('binaries', { 'x.exe': pe });
  for (const x of f) for (const k of ['id', 'severity', 'file', 'line', 'evidence', 'owasp', 'remediation']) assert.ok(k in x, k);
});

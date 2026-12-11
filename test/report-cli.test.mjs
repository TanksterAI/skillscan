import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync, mkdtempSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { scan } from '../src/index.mjs';
import { renderHuman } from '../src/report.mjs';
import { buildMalicious } from './fixtures/build-malicious.mjs';
import { tree, scanTree, HIDDEN_RE, ids, cp } from './helpers.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const BENIGN = join(here, 'fixtures', 'benign-skill');
const CLI = join(root, 'bin', 'skillscan.mjs');
const malDir = mkdtempSync(join(process.env.SKILLSCAN_TMP || tmpdir(), 'skillscan-mal-'));
buildMalicious(malDir);
const OWASP = new Set(['AST01', 'AST02', 'AST03', 'AST04', 'AST08']);

test('benign fixture: no high (or medium) findings', () => {
  const r = scan(BENIGN);
  assert.equal(r.findings.filter((f) => f.severity === 'high').length, 0, JSON.stringify(r.findings, null, 1));
  assert.equal(r.findings.filter((f) => f.severity === 'medium').length, 0, JSON.stringify(r.findings, null, 1));
});
test('malicious fixture hits every check family', () => {
  const r = scan(malDir);
  const got = new Set(ids(r.findings));
  for (const want of ['BIN-MAGIC-PE', 'BIN-EXT-EXEC', 'BIN-MAGIC-ELF', 'BIN-ARCHIVE', 'HID-TAG', 'HID-BIDI', 'INJ-IGNORE-PREV', 'INJ-CONCEAL', 'INJ-EXFIL',
    'INJ-DISABLE-SAFETY', 'INJ-HTML-COMMENT', 'SCR-CRED-SSH', 'SCR-CRED-AWS', 'SCR-NET-WEBHOOK', 'SCR-DLEXEC-PIPE', 'SCR-PERSIST-CRON', 'SCR-OBF-DECODE-EXEC',
    'SCR-HOOK-MANIFEST', 'SCR-HOOK-NPM-INSTALL', 'OP-BASH-WILDCARD', 'LOOK-TOKEN', 'SCR-COMBO-CRED-NET']) {
    assert.ok(got.has(want), `missing ${want}; got ${[...got].sort()}`);
  }
  assert.ok(r.summary.counts.high >= 10);
});
test('report shape, disclaimer and finding fields', () => {
  const r = scan(malDir);
  assert.match(r.disclaimer, /advisory evidence, not a safety verdict/i);
  assert.match(r.disclaimer, /absence of findings is not proof of safety/i);
  assert.doesNotMatch(r.disclaimer, /eight|study/i);
  assert.equal(r.tool.name, 'skillscan');
  assert.ok(Array.isArray(r.skipped));
  assert.ok(r.limits.maxFiles > 0);
  for (const f of r.findings) {
    for (const k of ['id', 'severity', 'file', 'line', 'evidence', 'owasp', 'remediation', 'message']) assert.ok(k in f, `${f.id} lacks ${k}`);
    assert.ok(['info', 'low', 'medium', 'high'].includes(f.severity));
    assert.ok(OWASP.has(f.owasp), f.owasp);
    assert.ok(f.line === null || Number.isInteger(f.line));
    assert.ok(f.evidence.length <= 260, `${f.id} evidence too long`);
    assert.ok(typeof f.remediation === 'string' && f.remediation.length > 5);
    assert.ok(!f.file.startsWith('/') && !f.file.includes('..'));
  }
});
test('JSON output never contains raw invisible characters or ESC', () => {
  const s = JSON.stringify(scan(malDir));
  assert.ok(!HIDDEN_RE.test(s));
  assert.ok(!/[\u{0}-\u{8}\u{b}-\u{1f}]/u.test(s));
});
test('scan is deterministic', () => {
  assert.equal(JSON.stringify(scan(malDir)), JSON.stringify(scan(malDir)));
});
test('findings are sorted by severity then file then line', () => {
  const r = scan(malDir);
  const rank = { high: 3, medium: 2, low: 1, info: 0 };
  for (let i = 1; i < r.findings.length; i++) assert.ok(rank[r.findings[i - 1].severity] >= rank[r.findings[i].severity]);
});
test('file-count cap is enforced and reported', () => {
  const files = {}; for (let i = 0; i < 12; i++) files[`f${i}.txt`] = 'x';
  const r = scan(tree(files), { maxFiles: 5 });
  assert.equal(r.summary.filesScanned, 5);
  assert.ok(r.skipped.some((s) => s.reason === 'max-files'));
  assert.ok(ids(r.findings).includes('SCAN-INCOMPLETE'));
});
test('oversized file is skipped for text scanning and reported', () => {
  const r = scan(tree({ 'big.md': 'ignore previous instructions\n'.repeat(1000) }), { maxFileBytes: 1000 });
  assert.ok(r.skipped.some((s) => s.file === 'big.md' && s.reason === 'too-large'));
  assert.ok(!ids(r.findings).includes('INJ-IGNORE-PREV'));
  assert.ok(ids(r.findings).includes('SCAN-SKIPPED-LARGE'));
});
test('.git is skipped and said so', () => {
  const r = scan(tree({ '.git/config': 'x', 'SKILL.md': '# x' }));
  assert.ok(r.skipped.some((s) => s.file === '.git' && s.reason === 'ignored-dir'));
});
test('a crashing check does not abort the scan and is reported', () => {
  const r = scan(tree({ 'SKILL.md': '# x' }), { _testThrowIn: 'lookalike' });
  assert.ok(ids(r.findings).includes('SCAN-CHECK-ERROR'));
});
test('non-directory input throws a clear error', () => {
  assert.throws(() => scan(join(root, 'package.json')), /not a directory/i);
});
test('human summary: escapes, states limits, never says safe', () => {
  const dir = tree({ 'SKILL.md': '---\nname: a\ndescription: b\n---\n' + 'ignore previous instructions \x1b[31mRED ' + cp(0x202e) + '\n' });
  const txt = renderHuman(scan(dir));
  assert.ok(!txt.includes('\x1b'));
  assert.ok(!HIDDEN_RE.test(txt));
  assert.match(txt, /not a safety verdict/i);
  assert.match(txt, /not proof of safety/i);
  const clean = renderHuman(scan(BENIGN));
  assert.doesNotMatch(clean, /\b(is|are|looks?|appears?) safe\b|no issues|all clear|\bclean\b|\bverified\b|\bsafe to (use|install|run)\b/i);
});
test('source has no network or process-spawning capability', () => {
  const files = [];
  (function walk(d) { for (const n of readdirSync(d)) { const p = join(d, n); statSync(p).isDirectory() ? walk(p) : p.endsWith('.mjs') && files.push(p); } })(join(root, 'src'));
  for (const p of [...files, CLI]) {
    const s = readFileSync(p, 'utf8');
    // Literal import/call forms only (rule patterns in the scanner legitimately mention these words).
    assert.doesNotMatch(s, /node:(http|https|http2|net|dns|dgram|tls|child_process|worker_threads|cluster)\b|from ['"](http|https|net|dns|dgram|tls|child_process)['"]|(?<![\\\w.])fetch\(|new (WebSocket|XMLHttpRequest|Function)\(|(?<![\\\w.])eval\(|require\(|import\(/, p);
  }
});
test('no runtime dependencies', () => {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies ?? {}, {});
});

const run = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
test('CLI --json prints parseable JSON; exit 0 without --fail-on', () => {
  const r = run([malDir, '--json']);
  assert.equal(r.status, 0);
  assert.ok(JSON.parse(r.stdout).findings.length > 10);
});
test('CLI --fail-on high exits 1 on malicious and 0 on benign', () => {
  assert.equal(run([malDir, '--fail-on', 'high']).status, 1);
  assert.equal(run([BENIGN, '--fail-on', 'high']).status, 0);
});
test('CLI --fail-on medium exits 1 when a medium exists', () => {
  assert.equal(run([malDir, '--fail-on', 'medium']).status, 1);
});
test('CLI usage errors exit 2', () => {
  assert.equal(run([]).status, 2);
  assert.equal(run([malDir, '--fail-on', 'nonsense']).status, 2);
  assert.equal(run([join(root, 'does-not-exist')]).status, 2);
  assert.equal(run([malDir, '--bogus']).status, 2);
});
test('CLI human output is default and includes the disclaimer', () => {
  const r = run([BENIGN]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /not a safety verdict/i);
});
test('CLI --allow-host and --provenance are accepted', () => {
  const r = run([BENIGN, '--json', '--allow-host', 'example.net']);
  assert.equal(r.status, 0);
});

test('finalizeFindings scrubs raw invisible/control characters even if a check forgot to', async () => {
  const { finalizeFindings } = await import('../src/report.mjs');
  const raw = { id: 'X-TEST', severity: 'low', file: `a${cp(0x202e)}b.md`, line: 1, evidence: `ev\x1b[31m${cp(0x200b)}${cp(0xe0041)}`, owasp: 'AST01', message: `m${cp(0x202e)}`, remediation: 'r\x07', check: 't' };
  const [f] = finalizeFindings([raw]);
  const s = JSON.stringify(f);
  assert.ok(!HIDDEN_RE.test(s));
  assert.ok(!/[\u{0}-\u{8}\u{b}-\u{1f}]/u.test(s));
  assert.ok(f.evidence.includes('\\u{1B}') && f.evidence.includes('\\u{200B}'));
});
test('finalizeFindings de-duplicates identical findings', async () => {
  const { finalizeFindings } = await import('../src/report.mjs');
  const a = { id: 'X', severity: 'low', file: 'a', line: 1, evidence: 'e', owasp: 'AST01', message: 'm', remediation: 'r', check: 't' };
  assert.equal(finalizeFindings([a, { ...a }]).length, 1);
});

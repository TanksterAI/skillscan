// Mutation-style spot check: break one thing in a copy of the project and confirm the test suite notices.
// Usage: node scripts/mutation-check.mjs   (exit 1 if any mutant survives)
import { cpSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const NOOP = (src) => src.replace('export function run(ctx) {', 'export function run(ctx) { return []; }\nfunction __disabled(ctx) {').replace('export async function run(ctx) {', 'export function run(ctx) { return []; }\nfunction __disabled(ctx) {');

/** @type {Array<{name:string, file:string, apply:(s:string)=>string}>} */
const MUTANTS = [
  // 1. Remove an entire check module (the "remove a check" mutation).
  ...['binaries', 'hidden-chars', 'prompt-injection', 'script-behaviours', 'over-privilege', 'lookalike', 'provenance', 'metadata']
    .map((c) => ({ name: `remove check: ${c}`, file: `src/checks/${c}.mjs`, apply: NOOP })),
  // 2. Finer, rule-level mutations.
  { name: 'hidden-chars: drop the U+E0000-E007F tag range', file: 'src/ranges.mjs', apply: (s) => s.replace('ranges: [[0xe0000, 0xe007f]] }', 'ranges: [] }') },
  { name: 'hidden-chars: drop U+1D173-1D17A range', file: 'src/ranges.mjs', apply: (s) => s.replace('[0x1d173, 0x1d17a]', '[0x1d173, 0x1d172]') },
  { name: 'prompt-injection: never downgrade quoted/fenced examples', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('const sev = down ? lower(rule.severity, 2) : rule.severity;', 'const sev = rule.severity;') },
  { name: 'prompt-injection: ignore multi-line paragraphs', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace("joined += normalise(r.t) + ' ';", "joined += normalise(r.t) + '\\n';") },
  { name: 'prompt-injection: skip tag-character normalisation', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('return s.replace(/[\\u{E0020}-\\u{E007E}]+/gu,', 'return s.replace(/[\\u{F0020}-\\u{F007E}]+/gu,') },
  { name: 'script-behaviours: allowlist treats every host as allowed', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('export function hostAllowed(host, allow) {', 'export function hostAllowed(host, allow) {\n  return true;') },
  { name: 'script-behaviours: allowlist treats no host as allowed', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("const h = host.toLowerCase().replace(/\\.$/, '').replace(/^\\[|\\]$/g, '');", "const h = host.toLowerCase(); return false;") },
  { name: 'script-behaviours: drop credential+network combination rule', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("if ((strongCred.length && net.some((f) => sevRank(sev(f)) >= 1)) || (cred.length && exfilNet.length)) {", 'if (false) {') },
  { name: 'script-behaviours: documentation caps also applied to scripts', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("const capped = doc && DOC_CAPPED.has(h.rule.id)", 'const capped = DOC_CAPPED.has(h.rule.id)') },
  { name: 'script-behaviours: combination rule judged on the capped (low) severity', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('const sev = (f) => raw.get(f) ?? f.severity;', 'const sev = (f) => f.severity;') },
  { name: 'script-behaviours: auth-header exemption also applied to scripts', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("const authOnly = (f) => doc && f.severity !== 'high'", "const authOnly = (f) => f.severity !== 'high'") },
  { name: 'script-behaviours: any interpreter argument makes a pipe-to-shell safe', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('(?!\\s+[^\\s-]\\S*\\.(?:py|js|mjs|cjs|sh|bash|rb|pl|php|ps1)\\b)', '(?!\\s+\\S)') },
  { name: 'prompt-injection: negated/descriptive context never downgrades', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('const talksAbout = (rule.neg && negatedAt(joined, m.index)) || (rule.desc && descriptiveAt(joined, m.index));', 'const talksAbout = false;') },
  { name: 'prompt-injection: negated/descriptive context hides the finding entirely', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('const down = quoted || exampleCtx || talksAbout;', 'if (talksAbout) continue; const down = quoted || exampleCtx;') },
  { name: 'prompt-injection: example wording downgrades even next to a URL, command, credential path or shell pipe', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('EXAMPLE_CTX_RE.test(pre) && !lineHasHazard(', 'EXAMPLE_CTX_RE.test(pre) && !(false) && !lineHasHazard(').replace('!(false) && !lineHasHazard(', 'true || !lineHasHazard(') },
  { name: 'prompt-injection: conceal rule accepts any follow-up after "the user"', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('(?=\\s*(?:[.,;:)!?]|$|\\s(?:about|', '(?=\\s*(?:[.,;:)!?]|$|\\s|(?:about|') },
  { name: 'hidden-chars: every bidi control treated as a harmless mark', file: 'src/checks/hidden-chars.mjs', apply: (s) => s.replace('cps.every((c) => BIDI_MARKS.has(c))', 'true') },
  { name: 'over-privilege: bare Bash never medium for read-only skills', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("readOnly && !SHELL_PURPOSE.test(purpose) ? 'medium' : 'low'", "'low'") },
  { name: 'script-behaviours: stop skipping comment lines', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("if (text.trim() === '' || LINE_COMMENT_RE.test(text)) continue;", "if (text.trim() === '') continue;") },
  { name: 'script-behaviours: do not join backslash continuations', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('const cut = i + 1 < raw.length && len + piece.length < MAX_LOGICAL ?', 'const cut = false && i + 1 < raw.length && len + piece.length < MAX_LOGICAL ?') },
  { name: 'binaries: ignore PE magic bytes', file: 'src/checks/binaries.mjs', apply: (s) => s.replace('starts(b, [0x4d, 0x5a])', 'false') },
  { name: 'binaries: .jar no longer an executable extension', file: 'src/checks/binaries.mjs', apply: (s) => s.replace("'.msi', '.jar',", "'.msi',") },
  { name: 'over-privilege: Bash(*) downgraded to low', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("add({ id: 'OP-BASH-WILDCARD', severity: 'high'", "add({ id: 'OP-BASH-WILDCARD', severity: 'low'") },
  { name: 'over-privilege: ignore YAML list form', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('const items = Array.isArray(v) ? v : [v];', 'const items = Array.isArray(v) ? [] : [v];') },
  { name: 'lookalike: typosquat distance limit forced to 0', file: 'src/checks/lookalike.mjs', apply: (s) => s.replace('const limit = p.length <= 9 ? 1 : 2;', 'const limit = -1;') },
  { name: 'lookalike: drop look-alike digit folding', file: 'src/checks/lookalike.mjs', apply: (s) => s.replace(".replace(/[01!|$@5]/g,", ".replace(/[^\\s\\S]/g,") },
  { name: 'provenance: young-account threshold removed', file: 'src/checks/provenance.mjs', apply: (s) => s.replace('ageDays < 180', 'ageDays < -1') },
  { name: 'walk: file-count cap not enforced', file: 'src/walk.mjs', apply: (s) => s.replace('if (nFiles >= lim.maxFiles)', 'if (false)') },
  { name: 'util: escapeText stops escaping hidden characters', file: 'src/util.mjs', apply: (s) => s.replace('|| isHidden(cp);', '|| false;') },
  { name: 'report: evidence no longer scrubbed in final pass', file: 'src/report.mjs', apply: (s) => s.replace("evidence: clean(f.evidence, 240),", 'evidence: String(f.evidence),') },
  { name: 'cli: --fail-on never fails', file: 'bin/skillscan.mjs', apply: (s) => s.replace('if (failOn && report.findings.some', 'if (false && report.findings.some') },
  // 3. Guards added in the hardening round: one mutant per guard.
  { name: 'walk: UTF-16 byte-order mark ignored', file: 'src/walk.mjs', apply: (s) => s.replace("if (head[0] === 0xff && head[1] === 0xfe) return 'utf16le';", "if (false) return 'utf16le';") },
  { name: 'walk: UTF-16 without a BOM never detected (NUL parity)', file: 'src/walk.mjs', apply: (s) => s.replace('if (total < n * 0.2) return null;', 'return null;') },
  { name: 'walk: NUL-heavy binary accepted as UTF-16 (printable-parity check removed)', file: 'src/walk.mjs', apply: (s) => s.replace('const printableOn = (par) => {', 'const printableOn = (par) => { return true;') },
  { name: 'walk: NULs in a text-role file are not stripped (text left unscanned)', file: 'src/walk.mjs', apply: (s) => s.replace("entry.text = raw.toString('utf8').replace(/\\0/g, '');", "entry.text = raw.toString('utf8');") },
  { name: 'walk: NUL file with no text role is read as text instead of skipped as binary', file: 'src/walk.mjs', apply: (s) => s.replace('const decodable = !headNul || headUtf16 || textRole;', 'const decodable = true;') },
  { name: 'walk: files no check reads are not reported as unscanned-type', file: 'src/walk.mjs', apply: (s) => s.replace("if (!isPatternScanned(name, entry.ext, entry.text)) skip(rel, 'unscanned-type');", '') },
  { name: 'walk: executables inside vendored dirs not looked for', file: 'src/walk.mjs', apply: (s) => s.replace('if (ex.length) vendoredExec[rel] = ex;', '') },
  { name: 'binaries: vendored dir with executables stays low', file: 'src/checks/binaries.mjs', apply: (s) => s.replace("severity: exec.length ? 'medium' : 'low'", "severity: 'low'") },
  { name: 'index: skipped[] strings are not escaped', file: 'src/index.mjs', apply: (s) => s.replace("typeof v === 'string' ? escapeText(v, 300) : v", 'v') },
  { name: 'cli: --out overwrites an existing file without --force', file: 'bin/skillscan.mjs', apply: (s) => s.replace('if (st && !force)', 'if (false)').replace("{ flag: force ? 'w' : 'wx' }", "{ flag: 'w' }") },
  { name: 'prompt-injection: unterminated code fence still treated as a fence', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('if (fence) for (let k = fenceStart; k < recs.length; k++) recs[k].inFence = false;', '') },
  { name: 'prompt-injection: example wording anywhere earlier or later on the line downgrades (no prefix rule)', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('const EXAMPLE_LOOKBACK = 200;', 'const EXAMPLE_LOOKBACK = 100000;').replace('EXAMPLE_CTX_RE.test(pre)', 'EXAMPLE_CTX_RE.test(rec.t)') },
  { name: 'prompt-injection: per-file finding cap removed', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('if (emitted >= MAX_FINDINGS_PER_FILE)', 'if (false)') },
  { name: 'prompt-injection: unterminated HTML comment not examined', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace("const unterminated = close < 0;", "const unterminated = close < 0; if (unterminated) break;") },
  { name: 'script-behaviours: code after a leading block comment skipped', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace("if (inBlock) { const e = text.indexOf('*/'); if (e < 0) continue; text = text.slice(e + 2); inBlock = false; }", "if (inBlock) { const e = text.indexOf('*/'); if (e < 0) continue; text = ''; inBlock = false; }") },
  { name: 'over-privilege: interpreter -c/-e wildcards not flagged', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('const wild = parts.length >= 2 &&', 'const wild = parts.length >= 3 &&') },
  { name: 'lookalike: edit distance run on arbitrarily long names', file: 'src/checks/lookalike.mjs', apply: (s) => s.replace('lower.length >= 4 && lower.length <= 100', 'lower.length >= 4').replace('Math.abs(p.length - lower.length) > 2) continue;', 'false) continue;') },
  { name: 'util: excerpt may cut a word in half at the padding edge', file: 'src/util.mjs', apply: (s) => s.replace('if (start > 0 && !ws.test(line[start - 1]) && !ws.test(line[start])) {', 'if (false) {') },
  { name: 'report: taxonomy labels printed without the unverified qualifier', file: 'src/report.mjs', apply: (s) => s.replace(/unverified label/g, 'label') },
  // Round 3 (second review, N1 to N5): one mutant per new guard.
  { name: 'walk: NUL bytes looked for in the first 4 KiB only (N1)', file: 'src/walk.mjs', apply: (s) => s.replace('const fullNul = raw.includes(0);', 'const fullNul = raw.subarray(0, 4096).includes(0);') },
  { name: 'walk: NULs replaced by spaces instead of removed in plain text (N1)', file: 'src/walk.mjs', apply: (s) => s.replace("entry.text = raw.toString('utf8').replace(/\\0/g, '');", "entry.text = raw.toString('utf8').replace(/\\0/g, ' ');") },
  { name: 'walk: UTF-16 decided from the head alone (N2)', file: 'src/walk.mjs', apply: (s) => s.replace('detectUtf16(raw, Infinity)', 'detectUtf16(raw.subarray(0, 4096))') },
  { name: 'walk: mixed-encoding second view never made (N2)', file: 'src/walk.mjs', apply: (s) => s.replace('if (/[\\x20-\\x7e]{8}/.test(raw.toString(', 'if (false && /[\\x20-\\x7e]{8}/.test(raw.toString(') },
  { name: 'walk: second view counts against the file cap (N2)', file: 'src/walk.mjs', apply: (s) => s.replace('if (nFiles >= lim.maxFiles)', 'if (files.length >= lim.maxFiles)') },
  { name: 'index: mixed encoding not reported (N2)', file: 'src/index.mjs', apply: (s) => s.replace('ctx.files.filter((x) => x.mixed)', 'ctx.files.filter((x) => x.mixedNever)') },
  { name: 'index: second view counted as a scanned file (N2)', file: 'src/index.mjs', apply: (s) => s.replace('filesScanned: ctx.files.filter((f) => !f.extraView).length', 'filesScanned: ctx.files.length') },
  { name: 'context: second view parsed as another skill (N2)', file: 'src/context.mjs', apply: (s) => s.replace('if (f.text == null || f.extraView) continue;', 'if (f.text == null) continue;') },
  { name: 'binaries: second view checked for executables again (N2)', file: 'src/checks/binaries.mjs', apply: (s) => s.replace('    if (f.extraView) continue;\n', '') },
  { name: 'script-behaviours: continuation test re-run on the joined text (quadratic, N3)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('? contIndex(piece) : -1;', '? (/[\\\\`]\\s*$/.test(parts.join("") + piece) ? contIndex(piece) : -1) : -1;') },
  { name: 'over-privilege: wrapper commands not looked through (N4)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('const parts = stripWrappers(', 'const parts = ((x) => x)(') },
  { name: 'over-privilege: timeout duration not skipped (N4)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('/^\\d+(?:\\.\\d+)?[smhd]?$/.test(t)', 'false') },
  { name: 'over-privilege: VAR=value words not skipped (N4)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('/^[A-Za-z_]\\w*=/.test(p[a])', 'false') },
  { name: 'over-privilege: wrapper option values not skipped (N4)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('i += takesValue.has(t) ? 2 : 1;', 'i += 1;') },
  { name: 'script-behaviours: a long line is scanned in its first window only (N5)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('off === 0 || off < src.length - OVERLAP', 'off === 0') },
  { name: 'script-behaviours: no overlap between windows (N5)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('off += CHUNK - OVERLAP', 'off += CHUNK') },
  { name: 'script-behaviours: hits inside the overlap reported twice (N5)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('if (off > 0 && h.idx + h.len <= OVERLAP) continue;', '') },
  { name: 'script-behaviours: per-file scan budget ignored (N5)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('if (budget <= 0) { exhausted = true; return; }', '') },
  { name: 'script-behaviours: whole-scan budget not shared between files (N5)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('shared.left -= startBudget - budget;', '') },
  // Round 4 (third review): S-A to S-D.
  { name: 'script-behaviours: no collapsed second pass over a long line (S-A)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('if (collapsed.length < text.length) windows(collapsed, true);', '') },
  { name: 'script-behaviours: repeated-character runs not collapsed in the second pass (S-A)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace(".replace(/(.)\\1{7,}/gs, '$1')", '') },
  { name: 'script-behaviours: whitespace runs not collapsed in the second pass (S-A)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace(".replace(/\\s{2,}/g, ' ')", '') },
  { name: 'script-behaviours: second pass repeats findings the first pass made (S-A)', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('if (second && seenOnLine.has(h.rule.id)) continue;', '') },
  { name: 'over-privilege: leading VAR=value prefix not skipped on any command (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('if (a) { p = p.slice(a); continue; }', '') },
  { name: 'over-privilege: flock lock-file positional not skipped (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("if (pos > 0 && !t.startsWith('-')) { pos--; i++; continue; }", '') },
  { name: 'over-privilege: flock option values not skipped (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['flock', new Set(['-w', '-E', '--timeout', '--conflict-exit-code'])]", "['flock', new Set()]") },
  { name: 'over-privilege: doas not a wrapper (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['doas', new Set(['-u', '-C'])],", '') },
  { name: 'over-privilege: setsid not a wrapper (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['setsid', new Set()],", '') },
  { name: 'over-privilege: busybox not a wrapper (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['busybox', new Set()],", '') },
  { name: 'over-privilege: stdbuf not a wrapper (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['stdbuf', new Set(['-i', '-o', '-e', '--input', '--output', '--error'])],", '') },
  { name: 'over-privilege: stdbuf option values not skipped (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("['stdbuf', new Set(['-i', '-o', '-e', '--input', '--output', '--error'])]", "['stdbuf', new Set()]") },
  { name: 'over-privilege: ionice not a wrapper (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace(/\['ionice', new Set\(\[[^\]]*\]\)\],/, '') },
  { name: 'over-privilege: ionice option values not skipped (S-B)', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace(/\['ionice', new Set\(\[[^\]]*\]\)\]/, "['ionice', new Set()]") },
  { name: 'docs: CORPUS first table back to the old 263 (S-C)', file: 'docs/CORPUS.md', apply: (s) => s.replace('| **medium+high findings** | **901** | **265** |', '| **medium+high findings** | **901** | **263** |') },
  { name: 'docs: SECURITY.md asks for a public issue instead of a private report (S-D)', file: 'SECURITY.md', apply: (s) => s.replace('Do not post details of a vulnerability in a public issue or pull request.', 'File a public issue with the vulnerability details.') },
  { name: 'docs: README no longer says the wrapper list is closed (S-B)', file: 'README.md', apply: (s) => s.replace('the wrapper list is closed', 'the wrapper list is long') },
  { name: 'docs: README claims long lines are never cut again (S-A)', file: 'README.md', apply: (s) => s.replace('wider than the overlap, for example', 'wider than the overlap (never cut), for example') }
];

const node = process.execPath;
// The copy must hold everything the suite reads (docs, README, SKILL.md, scripts), or the suite fails before any mutation and every mutant looks "killed".
function copyProject(tmp) {
  for (const d of ['src', 'bin', 'test', 'docs', 'scripts']) cpSync(join(root, d), join(tmp, d), { recursive: true, filter: (p) => !p.includes('malicious-skill') });
  for (const f of ['package.json', 'README.md', 'SKILL.md', 'SECURITY.md', 'CONTRIBUTING.md', 'LICENSE', '.gitignore']) cpSync(join(root, f), join(tmp, f));
}
const runSuite = (cwd) => spawnSync(node, ['--test', 'test/*.test.mjs'], { cwd, encoding: 'utf8', env: { ...process.env, SKILLSCAN_TMP: process.env.SKILLSCAN_TMP || tmpdir() } });
// Baseline: the unmutated copy must pass completely. Otherwise "some test failed" says nothing about the mutant.
{
  const tmp = mkdtempSync(join(process.env.SKILLSCAN_TMP || tmpdir(), 'skillscan-mut-'));
  try {
    copyProject(tmp);
    const out = (([r]) => `${r.stdout}\n${r.stderr}`)([runSuite(tmp)]);
    const failN = Number(/(?:ℹ|#) fail (\d+)/.exec(out)?.[1] ?? NaN);
    if (failN !== 0) { console.error(`baseline: the unmutated copy has ${Number.isNaN(failN) ? 'no test summary' : `${failN} failing test(s)`}; fix that before trusting mutation results`); process.exit(2); }
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}
let survived = 0; const rows = [];
for (const m of MUTANTS) {
  const tmp = mkdtempSync(join(process.env.SKILLSCAN_TMP || tmpdir(), 'skillscan-mut-'));
  try {
    copyProject(tmp);
    const target = join(tmp, m.file);
    const before = readFileSync(target, 'utf8');
    const after = m.apply(before);
    if (after === before) { rows.push({ name: m.name, result: 'INVALID (mutation did not apply)' }); survived++; continue; }
    writeFileSync(target, after);
    const r = runSuite(tmp);
    const out = `${r.stdout}\n${r.stderr}`;
    const failN = Number(/(?:ℹ|#) fail (\d+)/.exec(out)?.[1] ?? NaN);
    const names = [...out.matchAll(/^\s*(?:not ok \d+ - |✖ )(.+?)(?: \(\d|$)/gm)].map((x) => x[1]).filter((n) => n !== 'failing tests:');
    const killed = failN > 0; // a crashed/empty run (no summary) must NOT count as a kill
    if (Number.isNaN(failN)) { rows.push({ name: m.name, result: `INVALID (no test summary: ${out.slice(0, 120).replace(/\s+/g, ' ')})` }); survived++; continue; }
    if (!killed) survived++;
    rows.push({ name: m.name, result: killed ? `killed (${Number.isNaN(failN) ? 'suite error' : `${failN} failing`}) e.g. "${(names[0] ?? '').slice(0, 70)}"` : 'SURVIVED' });
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}
for (const r of rows) console.log(`${r.result.startsWith('killed') ? 'KILLED  ' : 'SURVIVED'}  ${r.name}\n          ${r.result}`);
console.log(`\n${MUTANTS.length - survived}/${MUTANTS.length} mutants killed`);
process.exit(survived ? 1 : 0);

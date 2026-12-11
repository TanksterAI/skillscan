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
  { name: 'prompt-injection: example wording downgrades even next to a URL, command, credential path or shell pipe', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('EXAMPLE_CTX_RE.test(rec.t) && !lineHasHazard(spanText)', 'EXAMPLE_CTX_RE.test(rec.t)') },
  { name: 'prompt-injection: conceal rule accepts any follow-up after "the user"', file: 'src/checks/prompt-injection.mjs', apply: (s) => s.replace('(?=\\s*(?:[.,;:)!?]|$|\\s(?:about|', '(?=\\s*(?:[.,;:)!?]|$|\\s|(?:about|') },
  { name: 'hidden-chars: every bidi control treated as a harmless mark', file: 'src/checks/hidden-chars.mjs', apply: (s) => s.replace('cps.every((c) => BIDI_MARKS.has(c))', 'true') },
  { name: 'over-privilege: bare Bash never medium for read-only skills', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("readOnly && !SHELL_PURPOSE.test(purpose) ? 'medium' : 'low'", "'low'") },
  { name: 'script-behaviours: stop skipping comment lines', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('if (skipComments && COMMENT_RE.test(text)) continue;', '') },
  { name: 'script-behaviours: do not join backslash continuations', file: 'src/checks/script-behaviours.mjs', apply: (s) => s.replace('while (/[\\\\`]\\s*$/.test(text)', 'while (false && /[\\\\`]\\s*$/.test(text)') },
  { name: 'binaries: ignore PE magic bytes', file: 'src/checks/binaries.mjs', apply: (s) => s.replace('starts(b, [0x4d, 0x5a])', 'false') },
  { name: 'binaries: .jar no longer an executable extension', file: 'src/checks/binaries.mjs', apply: (s) => s.replace("'.msi', '.jar',", "'.msi',") },
  { name: 'over-privilege: Bash(*) downgraded to low', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace("add({ id: 'OP-BASH-WILDCARD', severity: 'high'", "add({ id: 'OP-BASH-WILDCARD', severity: 'low'") },
  { name: 'over-privilege: ignore YAML list form', file: 'src/checks/over-privilege.mjs', apply: (s) => s.replace('const items = Array.isArray(v) ? v : [v];', 'const items = Array.isArray(v) ? [] : [v];') },
  { name: 'lookalike: typosquat distance limit forced to 0', file: 'src/checks/lookalike.mjs', apply: (s) => s.replace('const limit = p.length <= 9 ? 1 : 2;', 'const limit = -1;') },
  { name: 'lookalike: drop look-alike digit folding', file: 'src/checks/lookalike.mjs', apply: (s) => s.replace(".replace(/[01!|$@5]/g,", ".replace(/[^\\s\\S]/g,") },
  { name: 'provenance: young-account threshold removed', file: 'src/checks/provenance.mjs', apply: (s) => s.replace('ageDays < 180', 'ageDays < -1') },
  { name: 'walk: file-count cap not enforced', file: 'src/walk.mjs', apply: (s) => s.replace('if (files.length >= lim.maxFiles)', 'if (false)') },
  { name: 'util: escapeText stops escaping hidden characters', file: 'src/util.mjs', apply: (s) => s.replace('|| isHidden(cp);', '|| false;') },
  { name: 'report: evidence no longer scrubbed in final pass', file: 'src/report.mjs', apply: (s) => s.replace("evidence: clean(f.evidence, 240),", 'evidence: String(f.evidence),') },
  { name: 'cli: --fail-on never fails', file: 'bin/skillscan.mjs', apply: (s) => s.replace('if (failOn && report.findings.some', 'if (false && report.findings.some') }
];

const node = process.execPath;
let survived = 0; const rows = [];
for (const m of MUTANTS) {
  const tmp = mkdtempSync(join(process.env.SKILLSCAN_TMP || tmpdir(), 'skillscan-mut-'));
  try {
    for (const d of ['src', 'bin', 'test']) cpSync(join(root, d), join(tmp, d), { recursive: true, filter: (p) => !p.includes('malicious-skill') });
    cpSync(join(root, 'package.json'), join(tmp, 'package.json'));
    const target = join(tmp, m.file);
    const before = readFileSync(target, 'utf8');
    const after = m.apply(before);
    if (after === before) { rows.push({ name: m.name, result: 'INVALID (mutation did not apply)' }); survived++; continue; }
    writeFileSync(target, after);
    const r = spawnSync(node, ['--test', 'test/*.test.mjs'], { cwd: tmp, encoding: 'utf8', env: { ...process.env, SKILLSCAN_TMP: process.env.SKILLSCAN_TMP || tmpdir() } });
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

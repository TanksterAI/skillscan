// False-positive measurement on a corpus of real skill folders.
// Usage: node scripts/corpus.mjs --root label=/abs/dir [--root label=/abs/dir ...] [--out report.json] [--list list.txt] [--top 5]
// A "skill folder" is the outermost directory that contains a SKILL.md. Folders whose SKILL.md is byte-identical
// to one already seen are counted as duplicates and not scanned twice. Nothing is executed; scanning is the same
// offline scan() the CLI uses.
import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { createHash } from 'node:crypto';
import { scan } from '../src/index.mjs';

const args = process.argv.slice(2);
const roots = []; let out = null; let listOut = null; let top = 5;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--root') { const [label, ...p] = args[++i].split('='); roots.push({ label, dir: p.join('=') }); }
  else if (args[i] === '--out') out = args[++i];
  else if (args[i] === '--list') listOut = args[++i];
  else if (args[i] === '--top') top = Number(args[++i]);
}
if (!roots.length) { process.stderr.write('need at least one --root label=dir\n'); process.exit(2); }

const SKIP = new Set(['node_modules', '.git', '.trash']); // .trash = plugin-manager recycle bin, not installed skills
const kindOf = (file) => (/\.(?:md|mdx|markdown|txt)$/i.test(file) ? 'doc' : /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|php|ps1|bat|cmd|pl|lua)$/i.test(file) ? 'script' : /(?:^|\/)SKILL\.md$/.test(file) ? 'doc' : 'other');
function findSkillDirs(dir, acc = []) {
  let ents; try { ents = readdirSync(dir, { withFileTypes: true }); } catch { return acc; }
  if (ents.some((e) => e.isFile() && e.name === 'SKILL.md')) { acc.push(dir); return acc; } // outermost only
  for (const e of ents) if (e.isDirectory() && !SKIP.has(e.name) && !e.isSymbolicLink()) findSkillDirs(join(dir, e.name), acc);
  return acc;
}

const seen = new Map(); const corpus = []; let dupes = 0;
for (const r of roots) {
  for (const d of findSkillDirs(r.dir).sort()) {
    const h = createHash('sha256').update(readFileSync(join(d, 'SKILL.md'))).digest('hex');
    if (seen.has(h)) { dupes++; continue; }
    seen.set(h, true);
    corpus.push({ label: r.label, rel: relative(r.dir, d) || '.', dir: d, sha: h.slice(0, 12) });
  }
}
if (listOut) writeFileSync(listOut, corpus.map((c) => `${c.label}\t${c.rel}\t${c.sha}`).join('\n') + '\n');

const perRule = {}; const perSkill = []; const t0 = Date.now();
for (const c of corpus) {
  let rep;
  try { rep = scan(c.dir); } catch (e) { perSkill.push({ ...c, error: String(e.message) }); continue; }
  const sev = rep.summary.counts;
  perSkill.push({ label: c.label, rel: c.rel, high: sev.high, medium: sev.medium, low: sev.low, info: sev.info });
  const ruleSeenInSkill = new Set();
  for (const f of rep.findings) {
    const k = `${f.id}|${f.severity}`;
    const r = (perRule[k] ??= { id: f.id, severity: f.severity, findings: 0, skills: 0, kinds: {}, examples: [] });
    r.findings++; const kd = kindOf(f.file); r.kinds[kd] = (r.kinds[kd] ?? 0) + 1;
    if (!ruleSeenInSkill.has(k)) { ruleSeenInSkill.add(k); r.skills++; }
    if (r.examples.length < top) r.examples.push({ skill: `${c.label}:${c.rel}`, file: f.file, line: f.line, evidence: f.evidence });
  }
}
const withMH = perSkill.filter((s) => s.high + s.medium > 0);
const totals = perSkill.reduce((a, s) => ({ high: a.high + (s.high || 0), medium: a.medium + (s.medium || 0), low: a.low + (s.low || 0), info: a.info + (s.info || 0) }), { high: 0, medium: 0, low: 0, info: 0 });
const rules = Object.values(perRule).sort((a, b) => ['high', 'medium', 'low', 'info'].indexOf(a.severity) - ['high', 'medium', 'low', 'info'].indexOf(b.severity) || b.skills - a.skills);
const report = { skillsScanned: perSkill.length, duplicatesSkipped: dupes, scanErrors: perSkill.filter((s) => s.error).length, skillsWithMediumOrHigh: withMH.length, totals, seconds: Math.round((Date.now() - t0) / 1000), rules, skills: perSkill };
if (out) writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
process.stdout.write(`skills scanned: ${report.skillsScanned} (duplicates skipped: ${dupes}, errors: ${report.scanErrors})\n`);
process.stdout.write(`totals: ${totals.high} high, ${totals.medium} medium, ${totals.low} low, ${totals.info} info; skills with medium+high: ${withMH.length}\n\n`);
process.stdout.write('severity  rule                      findings  skills  (doc/script/other)\n');
for (const r of rules) process.stdout.write(`${r.severity.padEnd(9)} ${r.id.padEnd(25)} ${String(r.findings).padStart(8)} ${String(r.skills).padStart(7)}  (${r.kinds.doc ?? 0}/${r.kinds.script ?? 0}/${r.kinds.other ?? 0})\n`);

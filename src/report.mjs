import { SEVERITIES, sevRank, scrub, escapeText } from './util.mjs';

export const VERSION = '0.1.0';
export const DISCLAIMER =
  'Advisory evidence, not a safety verdict. Absence of findings is not proof of safety: this scanner is a small set of pattern-based heuristics. ' +
  'Pattern scanners miss reworded, obfuscated and non-English payloads, and they flag harmless text. Read the skill yourself, ' +
  'run unfamiliar code only in an isolated environment, and verify the publisher.';
export const TAXONOMY_NOTE = 'The AST ids and names on findings are unverified category labels used by this tool; they have not been checked against a published standard.';

export const OWASP = Object.freeze({
  AST01: 'Malicious skills',
  AST02: 'Supply chain compromise',
  AST03: 'Over-privileged skills',
  AST04: 'Insecure metadata',
  AST08: 'Poor scanning'
});

const SEV_ORDER = (s) => -sevRank(s);
const clean = (s, cap) => { const t = scrub(s ?? ''); return t.length > cap ? `${t.slice(0, cap - 3)}...` : t; };

/** Normalise, scrub, de-duplicate and sort findings. */
export function finalizeFindings(raw) {
  const seen = new Set();
  const out = [];
  for (const f of raw) {
    const g = {
      id: f.id, severity: f.severity, file: clean(f.file, 300), line: f.line ?? null,
      evidence: clean(f.evidence, 240), owasp: f.owasp, owaspName: OWASP[f.owasp] ?? '',
      message: clean(f.message, 500), remediation: clean(f.remediation, 400), check: f.check
    };
    if (f.downgraded) g.downgraded = true;
    const key = `${g.id}|${g.file}|${g.line}|${g.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(g);
  }
  out.sort((a, b) => SEV_ORDER(a.severity) - SEV_ORDER(b.severity) || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || (a.line ?? 0) - (b.line ?? 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return out;
}

export function summarise(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  const byOwasp = {};
  for (const f of findings) { counts[f.severity]++; byOwasp[f.owasp] = (byOwasp[f.owasp] ?? 0) + 1; }
  return { counts, byOwasp };
}

/** Human readable summary. All scanned text is already escaped; a final scrub guarantees it. */
export function renderHuman(report, { maxFindings = 150 } = {}) {
  const L = [];
  const c = report.summary.counts;
  L.push(`skillscan ${report.tool.version} - advisory report for ${report.target.name}`);
  L.push('');
  L.push(`NOTE: ${report.disclaimer}`);
  L.push(`NOTE: ${TAXONOMY_NOTE}`);
  L.push('');
  L.push(`Files examined: ${report.summary.filesScanned}   Skipped or not fully scanned: ${report.summary.filesSkipped}`);
  L.push(`Findings: ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info`);
  const notable = report.skipped.filter((s) => !['ignored-dir', 'vendored-dir', 'symlink'].includes(s.reason));
  if (report.skipped.length) {
    L.push('');
    L.push('Not scanned (see "skipped" in the JSON report):');
    const byReason = {};
    for (const s of report.skipped) (byReason[s.reason] ??= []).push(s.file);
    for (const [r, files] of Object.entries(byReason)) L.push(`  ${r}: ${files.length} (${files.slice(0, 3).join(', ')}${files.length > 3 ? ', ...' : ''})`);
    if (report.skippedOverflow) L.push(`  ...and ${report.skippedOverflow} more`);
  }
  void notable;
  if (!report.findings.length) {
    L.push('');
    L.push('These checks reported no findings. That says nothing about whether the skill is trustworthy: the checks are limited (see README).');
  }
  let shown = 0;
  for (const sev of ['high', 'medium', 'low', 'info']) {
    const group = report.findings.filter((f) => f.severity === sev);
    if (!group.length) continue;
    L.push('');
    L.push(`${sev.toUpperCase()} (${group.length})`);
    for (const f of group) {
      if (shown++ >= maxFindings) break;
      L.push(`  [${f.id}] ${f.file}${f.line != null ? `:${f.line}` : ''}  (${f.owasp} ${f.owaspName}, unverified label)${f.downgraded ? ' [downgraded: quoted/example]' : ''}`);
      L.push(`      ${f.message}`);
      if (f.evidence) L.push(`      evidence: ${f.evidence}`);
      L.push(`      fix: ${f.remediation}`);
    }
  }
  if (shown > maxFindings) L.push(`\n...${report.findings.length - maxFindings} more findings; use --json for the full list.`);
  L.push('');
  L.push('Scanned text is untrusted data. Nothing above was executed.');
  return scrub(L.join('\n'), { keepNewlines: true }) + '\n';
}

export const targetName = (root) => escapeText(root.split(/[\\/]/).filter(Boolean).pop() ?? root, 80);

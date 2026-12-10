import { buildContext } from './context.mjs';
import { finalizeFindings, summarise, DISCLAIMER, VERSION, targetName } from './report.mjs';
import { makeFinding, escapeText } from './util.mjs';
import * as binaries from './checks/binaries.mjs';
import * as hiddenChars from './checks/hidden-chars.mjs';
import * as promptInjection from './checks/prompt-injection.mjs';
import * as scriptBehaviours from './checks/script-behaviours.mjs';
import * as overPrivilege from './checks/over-privilege.mjs';
import * as lookalike from './checks/lookalike.mjs';
import * as provenance from './checks/provenance.mjs';
import * as metadata from './checks/metadata.mjs';

export const CHECKS = [binaries, hiddenChars, promptInjection, scriptBehaviours, overPrivilege, lookalike, metadata, provenance];

/** Findings about the scan itself: what was skipped and therefore not examined. */
function coverageFindings(ctx) {
  const out = [];
  const by = {};
  for (const s of ctx.skipped) (by[s.reason] ??= []).push(s);
  const add = (o) => out.push(makeFinding({ check: 'coverage', owasp: 'AST08', line: null, ...o }));
  for (const reason of ['max-files', 'total-bytes', 'max-depth']) {
    const list = by[reason];
    if (!list) continue;
    const n = list.length + (reason === 'max-files' ? ctx.skippedOverflow : 0);
    add({ id: 'SCAN-INCOMPLETE', severity: 'medium', file: '.', evidence: `${n} path(s) skipped: ${reason}; e.g. ${escapeText(list.slice(0, 3).map((s) => s.file).join(', '), 120)}`,
      message: `Scan is incomplete: ${reason} limit reached, so some content was never examined. A hostile skill can hide material past a cap.`,
      remediation: 'Rerun with a higher limit (--max-files, --max-file-bytes) or review the skipped paths by hand.' });
  }
  for (const s of (by['too-large'] ?? []).slice(0, 20)) {
    add({ id: 'SCAN-SKIPPED-LARGE', severity: 'low', file: s.file, evidence: `${s.size} bytes, over the per-file scan cap`,
      message: 'File is larger than the per-file size cap, so its text was not scanned (magic bytes were still checked).', remediation: 'Review it by hand, or rerun with a larger --max-file-bytes.' });
  }
  for (const s of (by.unreadable ?? []).slice(0, 20)) {
    add({ id: 'SCAN-SKIPPED-UNREADABLE', severity: 'low', file: s.file, evidence: 'unreadable', message: 'File or directory could not be read.', remediation: 'Fix permissions and rescan.' });
  }
  return out;
}

/**
 * Scan a skill/plugin directory. Synchronous, offline, deterministic.
 * @param {string} root
 * @param {{allowHosts?:string[], provenance?:string|object, now?:string|number, maxFiles?:number, maxFileBytes?:number, maxTotalBytes?:number, maxDepth?:number, largeFileBytes?:number, popularNames?:string[]}} [options]
 */
export function scan(root, options = {}) {
  const ctx = buildContext(root, options);
  const raw = [...coverageFindings(ctx)];
  const checks = [];
  for (const c of CHECKS) {
    try {
      if (options._testThrowIn === c.id) throw new Error('forced failure');
      const found = c.run(ctx);
      raw.push(...found);
      checks.push({ id: c.id, name: c.name, status: 'ok', findings: found.length });
    } catch (e) {
      checks.push({ id: c.id, name: c.name, status: 'error', findings: 0 });
      raw.push(makeFinding({ check: c.id, id: 'SCAN-CHECK-ERROR', severity: 'medium', file: '.', line: null, owasp: 'AST08', evidence: escapeText(String(e?.message ?? e), 120),
        message: `The "${c.id}" check crashed, so its results are missing from this report.`, remediation: 'Treat the report as incomplete and file a bug; review the skill by hand for that class of problem.' }));
    }
  }
  const findings = finalizeFindings(raw);
  const skipped = ctx.skipped.map((s) => ({ ...s, file: escapeText(s.file, 300) }));
  return {
    tool: { name: 'skillscan', version: VERSION },
    disclaimer: DISCLAIMER,
    // The path exactly as the caller gave it (not resolved), so reports built from a relative path carry no local absolute path.
    target: { name: targetName(ctx.root), path: escapeText(String(root), 300) },
    limits: { ...ctx.limits, allowHosts: ctx.allowHosts },
    summary: { ...summarise(findings), filesScanned: ctx.files.length, filesWithText: ctx.files.filter((f) => f.text != null).length, filesSkipped: ctx.skipped.length + ctx.skippedOverflow },
    checks,
    skipped,
    skippedOverflow: ctx.skippedOverflow,
    findings
  };
}

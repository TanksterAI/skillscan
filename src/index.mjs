import { buildContext } from './context.mjs';
import { finalizeFindings, summarise, DISCLAIMER, TAXONOMY_NOTE, VERSION, targetName } from './report.mjs';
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
  for (const f of ctx.files.filter((x) => x.nulStripped).slice(0, 20)) {
    add({ id: 'SCAN-BINARYISH-TEXT', severity: 'medium', file: f.rel, evidence: 'NUL bytes inside text; they were removed and the rest was scanned',
      message: 'File reads as text (markdown, script, SKILL.md, shebang, or text for its first 4 KiB) but contains NUL bytes. That is unusual for text and can be used to split a phrase or to hide content from tools that treat the file as binary.', remediation: 'Open the file in a hex viewer and find out why it contains NUL bytes.' });
  }
  for (const f of ctx.files.filter((x) => x.encoding).slice(0, 20)) {
    add({ id: 'SCAN-UTF16-TEXT', severity: f.name.toLowerCase() === 'skill.md' ? 'medium' : 'low', file: f.rel, evidence: `${f.encoding === 'utf16be' ? 'UTF-16BE' : 'UTF-16LE'} text, decoded and scanned`,
      message: 'File is UTF-16 encoded. Tools that read UTF-8 will not see the same text, so what you review may differ from what a scanner or loader reads.', remediation: 'Convert it to UTF-8 and check that the content is what you expect.' });
  }
  for (const f of ctx.files.filter((x) => x.mixed).slice(0, 20)) {
    add({ id: 'SCAN-MIXED-ENCODING', severity: 'medium', file: f.rel, evidence: 'UTF-16 and ASCII/UTF-8 bytes in the same file; scanned both ways',
      message: 'Part of the file is UTF-16 and part is ASCII or UTF-8. A reader and a scanner may see different text. Both readings were scanned.', remediation: 'Open the file in a hex viewer and find out why the encodings are mixed.' });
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
  const skipped = ctx.skipped.map((s) => Object.fromEntries(Object.entries(s).map(([k, v]) => [k, typeof v === 'string' ? escapeText(v, 300) : v])));
  return {
    tool: { name: 'skillscan', version: VERSION },
    disclaimer: DISCLAIMER,
    taxonomyNote: TAXONOMY_NOTE,
    // The path exactly as the caller gave it (not resolved), so reports built from a relative path carry no local absolute path.
    target: { name: targetName(ctx.root), path: escapeText(String(root), 300) },
    limits: { ...ctx.limits, allowHosts: ctx.allowHosts },
    summary: { ...summarise(findings), filesScanned: ctx.files.filter((f) => !f.extraView).length, filesWithText: ctx.files.filter((f) => f.text != null && !f.extraView).length, filesSkipped: ctx.skipped.length + ctx.skippedOverflow },
    checks,
    skipped,
    skippedOverflow: ctx.skippedOverflow,
    findings
  };
}

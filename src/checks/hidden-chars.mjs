// Check 2: hidden/invisible characters (bidi, zero-width, tag characters, other Default_Ignorable).
import { makeFinding, escapeText, splitLines, sevRank } from '../util.mjs';
import { classify } from '../ranges.mjs';
import { parseFrontmatter } from '../frontmatter.mjs';

export const id = 'hidden-chars';
export const name = 'Hidden characters';

const hex = (cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.text == null) continue;
    const isSkillMd = f.name.toLowerCase() === 'skill.md';
    const fmEnd = isSkillMd ? (() => { const fm = parseFrontmatter(f.text); return fm.present ? fm.endLine : 0; })() : 0;
    const lines = splitLines(f.text);
    for (let li = 0; li < lines.length; li++) {
      const line = lines[li];
      if (!/[^\x00-¬]/.test(line)) continue; // fast path: nothing above U+00AC
      /** @type {Map<string,{cls:any,cps:number[]}>} */
      const groups = new Map();
      let idx = 0;
      let first = -1;
      for (const ch of line) {
        const cp = ch.codePointAt(0);
        const cls = classify(cp);
        if (cls && !(cp === 0xfeff && li === 0 && idx === 0)) {
          if (!groups.has(cls.cls)) groups.set(cls.cls, { cls, cps: [] });
          groups.get(cls.cls).cps.push(cp);
          if (first < 0) first = idx;
        }
        idx += ch.length;
      }
      for (const { cls, cps } of groups.values()) {
        const inFm = li + 1 <= fmEnd;
        const uniq = [...new Set(cps)].slice(0, 6).map(hex).join(', ');
        let evidence = escapeText(line.trim(), 160);
        let decoded = '';
        if (cls.cls === 'tag') {
          decoded = cps.filter((c) => c >= 0xe0020 && c <= 0xe007e).map((c) => String.fromCharCode(c - 0xe0000)).join('');
          if (decoded) evidence = `${escapeText(line.replace(/[\u{E0000}-\u{E007F}]/gu, '').trim(), 70)} [decoded hidden text: "${escapeText(decoded, 100)}"]`;
        }
        out.push(makeFinding({
          check: id, id: cls.id, severity: cls.severity, file: f.rel, line: li + 1,
          owasp: inFm ? 'AST04' : 'AST01', evidence,
          message: `${cps.length} x ${cls.label} (${uniq}${new Set(cps).size > 6 ? ', ...' : ''})${inFm ? ' in frontmatter' : ''}${decoded ? '; the invisible characters encode readable ASCII' : ''}.`,
          remediation: 'Strip all invisible/format characters from skill files and re-review the text; legitimate content rarely needs them. Treat hidden instructions as hostile.'
        }));
      }
    }
  }
  out.sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  return out;
}

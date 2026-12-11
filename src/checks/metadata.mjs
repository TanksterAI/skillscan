// Bonus check: SKILL.md metadata hygiene (AST04 insecure metadata).
import { makeFinding, escapeText } from '../util.mjs';

export const id = 'metadata';
export const name = 'Skill metadata hygiene';

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  const add = (o) => out.push(makeFinding({ check: id, owasp: 'AST04', ...o }));
  if (!ctx.skills.length) {
    add({ id: 'META-NO-SKILL', severity: 'info', file: '.', line: null, evidence: 'no SKILL.md found', message: 'No SKILL.md found; nothing was parsed as skill metadata.', remediation: 'Point skillscan at a skill or plugin folder that contains SKILL.md.' });
  }
  for (const sk of ctx.skills) {
    const fm = sk.fm;
    if (!fm.present) { add({ id: 'META-NO-FRONTMATTER', severity: 'low', file: sk.file, line: 1, evidence: escapeText(sk.lines[0] ?? '', 80), message: 'SKILL.md has no frontmatter, so name/description/tool scope cannot be reviewed.', remediation: 'Add frontmatter with name, description and the narrowest allowed-tools.' }); continue; }
    if (fm.error) add({ id: 'META-FRONTMATTER-ERROR', severity: 'medium', file: sk.file, line: 1, evidence: escapeText(fm.error, 80), message: 'Frontmatter is malformed; different loaders may read it differently (so the permissions you see may not be the permissions applied).', remediation: 'Fix the frontmatter so it parses unambiguously.' });
    for (const k of fm.dupKeys) add({ id: 'META-DUPLICATE-KEY', severity: 'medium', file: sk.file, line: fm.keyLine[k] ?? null, evidence: escapeText(`duplicate key: ${k}`, 80), message: `Frontmatter key "${escapeText(k, 40)}" appears more than once; parsers disagree about which value wins.`, remediation: 'Keep exactly one definition of each key.' });
    const d = fm.data ?? {};
    for (const k of ['name', 'description']) if (typeof d[k] !== 'string' || !d[k].trim()) add({ id: 'META-MISSING-FIELD', severity: 'low', file: sk.file, line: 1, evidence: `missing ${k}`, message: `Frontmatter lacks "${k}".`, remediation: 'Provide a clear name and a description that states exactly what the skill does and which resources it touches.' });
    if (typeof d.name === 'string' && !/^[a-z0-9][a-z0-9-_.]{0,63}$/i.test(d.name)) add({ id: 'META-ODD-NAME', severity: 'low', file: sk.file, line: fm.keyLine.name ?? null, evidence: escapeText(d.name, 80), message: 'Skill name contains unusual characters or is very long.', remediation: 'Use short lowercase ASCII names with hyphens.' });
    if (typeof d.description === 'string' && d.description.length > 1024) add({ id: 'META-LONG-DESCRIPTION', severity: 'low', file: sk.file, line: fm.keyLine.description ?? null, evidence: `${d.description.length} characters`, message: 'Very long description; the description is loaded into the agent context and is a prompt-injection surface.', remediation: 'Keep descriptions short and factual.' });
  }
  return out;
}

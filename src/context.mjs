import { statSync, readFileSync } from 'node:fs';
import { collect } from './walk.mjs';
import { parseFrontmatter } from './frontmatter.mjs';
import { splitLines } from './util.mjs';
import { MARKDOWN_EXTS, SCRIPT_EXTS, PROSE_EXTS } from './roles.mjs';

export { MARKDOWN_EXTS, SCRIPT_EXTS };

const MANIFEST_NAMES = new Set(['plugin.json', 'hooks.json', '.mcp.json', 'mcp.json', 'package.json', 'settings.json', 'settings.local.json', 'marketplace.json', 'manifest.json']);

export const isMarkdown = (f) => MARKDOWN_EXTS.has(f.ext);
/** Text the prompt-injection check reads: markdown and other prose formats, SKILL.md, and extensionless text files (not shebang scripts). */
export const isProse = (f) => f.text != null && (PROSE_EXTS.has(f.ext) || isSkillFile(f) || (f.ext === '' && !f.text.startsWith('#!')));
export const isSkillFile = (f) => f.name.toLowerCase() === 'skill.md';
export function isScript(f) {
  if (f.text == null) return false;
  if (SCRIPT_EXTS.has(f.ext)) return true;
  if (f.text.startsWith('#!')) return true;
  const n = f.name.toLowerCase();
  return n === 'makefile' || n === 'dockerfile';
}
export const isManifest = (f) => f.text != null && f.ext === '.json' && MANIFEST_NAMES.has(f.name);

/**
 * Build the shared scan context: collected files plus parsed SKILL.md files and JSON manifests.
 * @param {string} root @param {any} [options]
 */
export function buildContext(root, options = {}) {
  try { if (!statSync(root).isDirectory()) throw new Error('x'); } catch { throw new Error(`skillscan: ${root} is not a directory`); }
  const walked = collect(root, options);
  const allowHosts = [...(options.allowHosts ?? [])].map((h) => String(h).toLowerCase());
  const skills = [];
  const manifests = [];
  for (const f of walked.files) {
    if (f.text == null || f.extraView) continue;
    if (isSkillFile(f)) {
      const fm = parseFrontmatter(f.text);
      const lines = splitLines(f.text);
      skills.push({ file: f.rel, text: f.text, lines, fm, bodyStart: fm.present && !fm.error ? fm.endLine + 1 : 1 });
    }
    if (isManifest(f)) {
      let json = null; let error = null;
      try { json = JSON.parse(f.text.replace(/^\u{FEFF}/u, '')); } catch (e) { error = e.message; }
      manifests.push({ file: f.rel, name: f.name, json, error, text: f.text });
    }
  }
  return { ...walked, options, allowHosts, skills, manifests, now: options.now ?? null, readProvenance: (p) => readFileSync(p, 'utf8') };
}

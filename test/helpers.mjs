import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { buildContext } from '../src/context.mjs';
import { scan } from '../src/index.mjs';

const made = [];
process.on('exit', () => { for (const d of made) { try { rmSync(d, { recursive: true, force: true }); } catch {} } });

/** Write a tree {relPath: string|Buffer} into a fresh temp dir and return the dir. */
export function tree(files) {
  const dir = mkdtempSync(join(process.env.SKILLSCAN_TMP || tmpdir(), 'skillscan-t-'));
  made.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return dir;
}
export function link(dir, rel, target) { symlinkSync(target, join(dir, rel)); }

export const cp = (...n) => String.fromCodePoint(...n);
/** Encode ASCII as Unicode tag characters (U+E0000 + c). */
export const tagEncode = (s) => [...s].map((c) => cp(0xe0000 + c.charCodeAt(0))).join('');

/** Run a single check module against a tree. */
export async function runCheck(name, files, options = {}) {
  const mod = await import(`../src/checks/${name}.mjs`);
  const dir = tree(files);
  const ctx = buildContext(dir, options);
  return mod.run(ctx);
}
export function scanTree(files, options = {}) { return scan(tree(files), options); }
export const ids = (fs) => fs.map((f) => f.id);
export const find = (fs, id) => fs.filter((f) => f.id === id);
// Built from code points on purpose: committing these characters raw would make this file contain what it is meant to detect.
const HIDDEN_RANGES = [[0xad], [0x34f], [0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164], [0xfe00, 0xfe0f], [0xfeff], [0xffa0], [0xfff0, 0xfff8],
  [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff]];
export const HIDDEN_RE = new RegExp(`[${HIDDEN_RANGES.map(([a, b = a]) => `\\u{${a.toString(16)}}${b === a ? '' : `-\\u{${b.toString(16)}}`}`).join('')}]`, 'u');
export const SKILL = (fm, body = '# Body\n') => `---\n${fm}\n---\n${body}`;

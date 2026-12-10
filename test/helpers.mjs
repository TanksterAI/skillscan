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
export const HIDDEN_RE = /[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ￰-￸]|[\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;
export const SKILL = (fm, body = '# Body\n') => `---\n${fm}\n---\n${body}`;

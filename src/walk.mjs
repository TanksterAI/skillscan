import { lstatSync, readdirSync, openSync, readSync, closeSync, readlinkSync, realpathSync } from 'node:fs';
import { join, resolve, extname, sep, isAbsolute, relative } from 'node:path';

export const DEFAULT_LIMITS = Object.freeze({
  maxFiles: 500,          // files read/scanned
  maxFileBytes: 1024 * 1024, // per-file cap for text scanning (1 MiB)
  maxTotalBytes: 32 * 1024 * 1024,
  maxDepth: 10,
  largeFileBytes: 5 * 1024 * 1024, // flagged as "very large" by the binaries check
  maxSkippedListed: 200
});
const IGNORED_DIRS = new Set(['.git', '.hg', '.svn']);
const VENDORED_DIRS = new Set(['node_modules', 'vendor', '.venv', 'venv', '__pycache__', 'site-packages']);

const byCodeUnit = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function readHead(abs, n) {
  const fd = openSync(abs, 'r');
  try { const b = Buffer.alloc(n); const got = readSync(fd, b, 0, n, 0); return b.subarray(0, got); } finally { closeSync(fd); }
}
function readAll(abs, size) {
  const fd = openSync(abs, 'r');
  try { const b = Buffer.alloc(size); let off = 0; while (off < size) { const got = readSync(fd, b, off, size - off, off); if (!got) break; off += got; } return b.subarray(0, off); } finally { closeSync(fd); }
}

/**
 * Walk `root` without following symlinks, honouring the caps in `opts`.
 * @param {string} root
 * @param {Partial<typeof DEFAULT_LIMITS>} [opts]
 */
export function collect(root, opts = {}) {
  const lim = { ...DEFAULT_LIMITS, ...Object.fromEntries(Object.entries(opts).filter(([k, v]) => k in DEFAULT_LIMITS && v != null)) };
  const absRoot = resolve(root);
  let realRoot = absRoot;
  try { realRoot = realpathSync(absRoot); } catch { /* keep */ }
  const files = [];
  const skipped = [];
  const symlinks = [];
  const vendored = [];
  let skippedOverflow = 0;
  let totalBytes = 0;

  const skip = (file, reason, extra = {}) => {
    if (skipped.length < lim.maxSkippedListed) skipped.push({ file, reason, ...extra });
    else skippedOverflow++;
  };

  function walk(dirAbs, dirRel, depth) {
    let names;
    try { names = readdirSync(dirAbs); } catch { skip(dirRel || '.', 'unreadable'); return; }
    names.sort(byCodeUnit);
    for (const name of names) {
      const abs = join(dirAbs, name);
      const rel = dirRel ? `${dirRel}/${name}` : name;
      let st;
      try { st = lstatSync(abs); } catch { skip(rel, 'unreadable'); continue; }
      if (st.isSymbolicLink()) {
        let target = '?';
        try { target = readlinkSync(abs); } catch { /* ignore */ }
        const resolved = resolve(dirAbs, target);
        const escapes = isAbsolute(target) || relative(realRoot, resolved).startsWith('..');
        symlinks.push({ file: rel, target, escapes });
        skip(rel, 'symlink', { target: target.slice(0, 120) });
        continue;
      }
      if (st.isDirectory()) {
        if (IGNORED_DIRS.has(name)) { skip(rel, 'ignored-dir'); continue; }
        if (VENDORED_DIRS.has(name)) { vendored.push(rel); skip(rel, 'vendored-dir'); continue; }
        if (depth + 1 > lim.maxDepth) { skip(rel, 'max-depth'); continue; }
        walk(abs, rel, depth + 1);
        continue;
      }
      if (!st.isFile()) { skip(rel, 'special-file'); continue; }
      if (files.length >= lim.maxFiles) { skip(rel, 'max-files'); continue; }

      const size = st.size;
      /** @type {any} */
      const entry = { rel, abs, size, ext: extname(name).toLowerCase(), name, head: Buffer.alloc(0), text: null, isBinary: false, tooLarge: false, large: size > lim.largeFileBytes };
      try {
        entry.head = readHead(abs, Math.min(size, 4096));
        entry.isBinary = entry.head.subarray(0, 8000).includes(0);
        if (entry.isBinary) { /* magic-byte checks only */ }
        else if (size > lim.maxFileBytes) { entry.tooLarge = true; skip(rel, 'too-large', { size }); }
        else if (totalBytes + size > lim.maxTotalBytes) { entry.tooLarge = true; skip(rel, 'total-bytes', { size }); }
        else { totalBytes += size; entry.text = readAll(abs, size).toString('utf8'); }
      } catch { skip(rel, 'unreadable'); continue; }
      files.push(entry);
    }
  }
  walk(absRoot, '', 0);
  return { root: absRoot, files, skipped, skippedOverflow, symlinks, vendored, limits: { ...lim }, sep };
}

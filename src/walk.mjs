import { lstatSync, readdirSync, openSync, readSync, closeSync, readlinkSync, realpathSync } from 'node:fs';
import { join, resolve, extname, sep, isAbsolute, relative } from 'node:path';
import { hasTextRole, isPatternScanned, EXEC_EXTS } from './roles.mjs';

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
 * UTF-16 detection: a byte-order mark, or NUL bytes that sit almost only on one byte parity (ASCII text in UTF-16).
 * The walker calls it on the whole file (sample = Infinity), never on the head alone; the head-only call is a cheap gate for files
 * that have no text role.
 * @returns {'utf16le'|'utf16be'|null}
 */
export function detectUtf16(head, sample = 4096) {
  if (head.length >= 2) {
    if (head[0] === 0xff && head[1] === 0xfe) return 'utf16le';
    if (head[0] === 0xfe && head[1] === 0xff) return 'utf16be';
  }
  const n = Math.min(head.length, sample) & ~1;
  if (n < 8) return null;
  let even = 0; let odd = 0;
  for (let i = 0; i < n; i++) if (head[i] === 0) { if (i & 1) odd++; else even++; }
  const total = even + odd;
  if (total < n * 0.2) return null;
  // ASCII text in UTF-16 has a NUL on one parity and a printable byte on the other. A font or image can
  // also be NUL-heavy, so the other parity must be (nearly) all printable ASCII or whitespace.
  const printableOn = (par) => { let ok = 0; let cnt = 0; for (let i = par; i < n; i += 2) { cnt++; const c = head[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++; } return cnt > 0 && ok >= cnt * 0.9; };
  if (odd >= total * 0.9 && printableOn(0)) return 'utf16le';
  if (even >= total * 0.9 && printableOn(1)) return 'utf16be';
  return null;
}
function decodeUtf16(buf, kind) {
  let b = buf.length & 1 ? buf.subarray(0, buf.length - 1) : buf;
  if (kind === 'utf16be') b = Buffer.from(b).swap16();
  return b.toString('utf16le').replace(/^\u{FEFF}/u, '');
}

const VENDOR_MAX_ENTRIES = 5000; const VENDOR_MAX_DEPTH = 8; const VENDOR_MAX_MAGIC = 300;
/** Bounded look inside a vendored directory for executables (by extension, or PE/ELF/Mach-O magic on extensionless files). Never follows symlinks. */
function vendoredExecutables(dirAbs, dirRel) {
  const found = []; let seen = 0; let magicReads = 0;
  const stack = [[dirAbs, dirRel, 0]];
  while (stack.length && seen < VENDOR_MAX_ENTRIES) {
    const [d, r, depth] = stack.pop();
    let names; try { names = readdirSync(d).sort(byCodeUnit); } catch { continue; }
    for (const name of names) {
      if (++seen > VENDOR_MAX_ENTRIES) break;
      const abs = join(d, name); const rel = `${r}/${name}`;
      let st; try { st = lstatSync(abs); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) { if (depth < VENDOR_MAX_DEPTH) stack.push([abs, rel, depth + 1]); continue; }
      if (!st.isFile()) continue;
      const ext = extname(name).toLowerCase();
      if (EXEC_EXTS.has(ext)) { found.push(rel); continue; }
      if (ext === '' && st.size >= 4 && magicReads < VENDOR_MAX_MAGIC) {
        magicReads++;
        try {
          const h = readHead(abs, 4);
          if ((h[0] === 0x4d && h[1] === 0x5a) || (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c && h[3] === 0x46) || ((h[0] === 0xcf || h[0] === 0xce) && h[1] === 0xfa && h[2] === 0xed && h[3] === 0xfe) || (h[0] === 0xca && h[1] === 0xfe && h[2] === 0xba && h[3] === 0xbe)) found.push(rel);
        } catch { /* ignore */ }
      }
    }
  }
  return found;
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
  const vendoredExec = {};
  let skippedOverflow = 0;
  let totalBytes = 0;
  let nFiles = 0; // real files; the second view of a mixed-encoding file does not count against the cap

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
        if (VENDORED_DIRS.has(name)) { vendored.push(rel); const ex = vendoredExecutables(abs, rel); if (ex.length) vendoredExec[rel] = ex; skip(rel, 'vendored-dir'); continue; }
        if (depth + 1 > lim.maxDepth) { skip(rel, 'max-depth'); continue; }
        walk(abs, rel, depth + 1);
        continue;
      }
      if (!st.isFile()) { skip(rel, 'special-file'); continue; }
      if (nFiles >= lim.maxFiles) { skip(rel, 'max-files'); continue; }

      const size = st.size;
      /** @type {any} */
      const entry = { rel, abs, size, ext: extname(name).toLowerCase(), name, head: Buffer.alloc(0), text: null, isBinary: false, tooLarge: false, large: size > lim.largeFileBytes, encoding: null, nulStripped: false };
      try {
        entry.head = readHead(abs, Math.min(size, 4096));
        const headNul = entry.head.includes(0);
        const bom = entry.head.length >= 2 && ((entry.head[0] === 0xff && entry.head[1] === 0xfe) || (entry.head[0] === 0xfe && entry.head[1] === 0xff));
        const headUtf16 = headNul || bom ? detectUtf16(entry.head) : null;
        const textRole = hasTextRole(name, entry.ext, entry.head);
        entry.isBinary = headNul && !headUtf16;
        // A file with NUL bytes in its head and no text role is a real binary: listed as skipped. Anything that looked like text for
        // its first 4 KiB, or has a text role, is read in full, and the NUL and UTF-16 decisions are made on the whole file.
        const decodable = !headNul || headUtf16 || textRole;
        if (!decodable) skip(rel, 'binary');
        else if (size > lim.maxFileBytes) { entry.tooLarge = true; skip(rel, 'too-large', { size }); }
        else if (totalBytes + size > lim.maxTotalBytes) { entry.tooLarge = true; skip(rel, 'total-bytes', { size }); }
        else {
          totalBytes += size;
          const raw = readAll(abs, size);
          const fullNul = raw.includes(0);
          const utf16 = fullNul || bom ? detectUtf16(raw, Infinity) : null;
          if (utf16) {
            entry.encoding = utf16; entry.text = decodeUtf16(raw, utf16);
            // A file that is UTF-16 in one place and ASCII/UTF-8 in another is scanned both ways: the decoded text and the bytes as UTF-8 with NULs read as spaces.
            if (/[\x20-\x7e]{8}/.test(raw.toString('latin1'))) { entry.mixed = true; entry.altText = raw.toString('utf8').replace(/\0/g, ' ').replace(/^[\u{FFFD}\u{FEFF}]+/u, ''); }
          } else if (fullNul) { entry.nulStripped = true; entry.text = raw.toString('utf8').replace(/\0/g, ''); }
          else entry.text = raw.toString('utf8');
          if (!isPatternScanned(name, entry.ext, entry.text)) skip(rel, 'unscanned-type');
        }
      } catch { skip(rel, 'unreadable'); continue; }
      files.push(entry); nFiles++;
      // Second view of a mixed-encoding file: same names, so every content check reads it like the file itself. It is not counted as a file.
      if (entry.altText != null) files.push({ ...entry, head: Buffer.alloc(0), text: entry.altText, altText: null, extraView: true, encoding: null, mixed: false });
    }
  }
  walk(absRoot, '', 0);
  return { root: absRoot, files, skipped, skippedOverflow, symlinks, vendored, vendoredExec, limits: { ...lim }, sep };
}

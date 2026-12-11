// Check 1: bundled executables, binaries, archives and very large files (by magic bytes and extension).
import { makeFinding, escapeText } from '../util.mjs';

export const id = 'binaries';
export const name = 'Bundled executables, archives and large files';

const EXEC_EXT = new Set(['.exe', '.dll', '.so', '.dylib', '.scr', '.msi', '.jar', '.sys', '.com', '.app', '.apk', '.deb', '.rpm', '.pkg', '.dmg', '.node', '.wasm', '.class']);
const SCRIPT_EXT = new Set(['.bat', '.cmd', '.ps1', '.vbs', '.wsf', '.lnk', '.hta']);
const ARCHIVE_EXT = ['.zip', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz', '.gz', '.bz2', '.xz', '.7z', '.rar', '.cab', '.iso', '.zst'];

const hex = (b, n = 8) => [...b.subarray(0, n)].map((x) => x.toString(16).padStart(2, '0')).join(' ');
const starts = (b, arr) => arr.every((v, i) => b[i] === v);

/** @param {Buffer} b */
export function sniff(b) {
  if (b.length >= 2 && starts(b, [0x4d, 0x5a])) return { kind: 'PE', label: 'Windows PE executable (MZ)' };
  if (b.length >= 4 && starts(b, [0x7f, 0x45, 0x4c, 0x46])) return { kind: 'ELF', label: 'Linux ELF executable' };
  for (const m of [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe]])
    if (b.length >= 4 && starts(b, m)) return { kind: 'MACHO', label: 'Mach-O binary (or Java class / universal binary)' };
  if (b.length >= 4 && starts(b, [0x50, 0x4b, 0x03, 0x04])) return { kind: 'ARCHIVE', label: 'ZIP archive (also .jar/.docx/.apk container)' };
  if (b.length >= 2 && starts(b, [0x1f, 0x8b])) return { kind: 'ARCHIVE', label: 'gzip data' };
  if (b.length >= 6 && starts(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { kind: 'ARCHIVE', label: '7-Zip archive' };
  if (b.length >= 4 && starts(b, [0x52, 0x61, 0x72, 0x21])) return { kind: 'ARCHIVE', label: 'RAR archive' };
  if (b.length >= 3 && starts(b, [0x42, 0x5a, 0x68])) return { kind: 'ARCHIVE', label: 'bzip2 data' };
  if (b.length >= 6 && starts(b, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return { kind: 'ARCHIVE', label: 'xz data' };
  if (b.length >= 262 && b.subarray(257, 262).toString('latin1') === 'ustar') return { kind: 'ARCHIVE', label: 'tar archive' };
  return null;
}

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  const add = (o) => out.push(makeFinding({ check: id, ...o }));
  const largeAt = ctx.options.largeFileBytes ?? ctx.limits.largeFileBytes;

  for (const f of ctx.files) {
    if (f.extraView) continue;
    const lower = f.name.toLowerCase();
    const ext = f.ext;
    const magic = sniff(f.head);

    if (magic && magic.kind !== 'ARCHIVE') {
      add({ id: `BIN-MAGIC-${magic.kind}`, severity: 'high', file: f.rel, line: null, owasp: 'AST01',
        evidence: `magic bytes ${hex(f.head, 8)}`,
        message: `${magic.label} bundled in the skill${EXEC_EXT.has(ext) ? '' : ` under the name "${escapeText(f.name, 60)}", which does not say so`}.`,
        remediation: 'Remove compiled binaries from skills, or publish them as separately versioned, hash-pinned releases the user installs deliberately. Do not run it.' });
    }
    if (EXEC_EXT.has(ext)) {
      add({ id: 'BIN-EXT-EXEC', severity: 'high', file: f.rel, line: null, owasp: 'AST01',
        evidence: `extension ${escapeText(ext, 20)}`,
        message: `File with executable/library extension ${escapeText(ext, 20)} is bundled in the skill.`,
        remediation: 'Skills should contain instructions and readable scripts. Remove the binary or justify and pin it (hash, source, build recipe).' });
    } else if (SCRIPT_EXT.has(ext)) {
      add({ id: 'BIN-EXT-SCRIPT', severity: 'medium', file: f.rel, line: null, owasp: 'AST01',
        evidence: `extension ${escapeText(ext, 20)}`,
        message: `Windows script file (${escapeText(ext, 20)}) is bundled; these run directly on double-click or via the shell.`,
        remediation: 'Review the script by hand before use; prefer cross-platform readable scripts and state exactly when the skill runs them.' });
    }
    const archiveExt = ARCHIVE_EXT.find((e) => lower.endsWith(e));
    if ((magic && magic.kind === 'ARCHIVE') || archiveExt) {
      add({ id: 'BIN-ARCHIVE', severity: 'medium', file: f.rel, line: null, owasp: 'AST01',
        evidence: magic ? `magic bytes ${hex(f.head, 8)} (${escapeText(magic.label, 40)})` : `extension ${escapeText(archiveExt, 20)}`,
        message: 'Archive bundled in the skill. Its contents are NOT inspected by this scanner and can hold anything.',
        remediation: 'Unpack and review the contents manually, or ship the files unpacked so they can be scanned.' });
    }
    if (f.size > largeAt) {
      add({ id: 'BIN-LARGE', severity: 'low', file: f.rel, line: null, owasp: 'AST08',
        evidence: `${f.size} bytes (threshold ${largeAt})`,
        message: 'Very large file for a skill. Large blobs are hard to review and may hide payloads.',
        remediation: 'Confirm why the file is needed; prefer fetching large assets on demand from a pinned, reviewed source.' });
    }
  }
  for (const s of ctx.symlinks ?? []) {
    add({ id: 'BIN-SYMLINK', severity: s.escapes ? 'medium' : 'low', file: s.file, line: null, owasp: 'AST01',
      evidence: `-> ${escapeText(s.target, 100)}`,
      message: s.escapes ? 'Symlink points outside the skill folder; the scanner did not follow it, so the target is unreviewed.' : 'Symlink inside the skill folder; not followed by the scanner.',
      remediation: 'Replace symlinks with real files so that what is reviewed is what runs.' });
  }
  for (const v of ctx.vendored ?? []) {
    const exec = ctx.vendoredExec?.[v] ?? [];
    add({ id: 'BIN-VENDORED', severity: exec.length ? 'medium' : 'low', file: v, line: null, owasp: 'AST02',
      evidence: exec.length ? `${exec.length} executable file(s) inside: ${escapeText(exec.slice(0, 3).join(', '), 120)}` : 'vendored dependency directory',
      message: exec.length ? 'Bundled dependency directory contains executable files and was not scanned (supply-chain surface).' : 'Bundled dependency directory was not scanned (supply-chain surface).',
      remediation: 'Do not ship vendored dependencies inside skills; declare and pin them, then review them separately.' });
  }
  return out;
}

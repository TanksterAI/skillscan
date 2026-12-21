// Strict extraction of a repository tarball, for text and bytes that a stranger wrote.
//
// What is written is only what the checks below allow, and nothing is ever run:
// - Regular files and directories only. A symbolic link is never created (it is listed, so the
//   report can say it was there); hard links, devices, fifos and any entry type this reader does not
//   know refuse the whole archive.
// - Every path is checked before anything is written: no absolute path, no empty, "." or ".."
//   component, no backslash, drive letter, NUL or control character, valid UTF-8, bounded length and
//   depth. All entries must sit under one top directory (GitHub wraps a tarball in
//   `<owner>-<repo>-<sha>/`), which is dropped. A path under a symbolic link, a file named twice and
//   a file that is also a directory are refused.
// - Bombs: the gunzip stops at the expanded cap (a few kilobytes can expand to gigabytes), and the
//   reader counts entries and bytes, so a header that lies about a size is refused before its data.
// - Files are written with 0644 and never with the mode the archive asks for, so nothing extracted
//   is executable.
// The reader understands ustar, pax extended headers (path, size) and GNU long names, which is
// everything GitHub's tarballs use. Anything else it cannot read is refused, not guessed at.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve, sep } from 'node:path';
import { gunzip } from 'node:zlib';

export interface ArchiveLimits {
  /** The most bytes downloaded (the compressed tarball). */
  maxCompressedBytes: number;
  /** The most bytes the extracted files may add up to (also the gunzip output cap). */
  maxExpandedBytes: number;
  /** The most entries (files, directories and links) in the archive. */
  maxEntries: number;
  maxFileBytes: number;
  /** Directories below the top directory. */
  maxDepth: number;
  maxPathBytes: number;
  maxComponentBytes: number;
  maxSymlinksListed: number;
}

export const ARCHIVE_LIMITS: ArchiveLimits = {
  maxCompressedBytes: 20 * 1024 * 1024,
  maxExpandedBytes: 32 * 1024 * 1024,
  maxEntries: 5000,
  maxFileBytes: 16 * 1024 * 1024,
  maxDepth: 30,
  maxPathBytes: 1024,
  maxComponentBytes: 255,
  maxSymlinksListed: 50,
};

export type ArchiveErrorCode = 'unsafe_archive' | 'too_large' | 'bad_archive';

export class ArchiveError extends Error {
  readonly code: ArchiveErrorCode;
  constructor(code: ArchiveErrorCode, message: string) {
    super(message);
    this.name = 'ArchiveError';
    this.code = code;
  }
}

export interface ExtractSummary {
  files: number;
  directories: number;
  /** Bytes written. */
  bytes: number;
  /** Symbolic links the archive held, not created (at most `maxSymlinksListed` listed). */
  symlinks: Array<{ path: string; target: string }>;
  symlinkCount: number;
  /** The name of the directory the archive was wrapped in (GitHub: `<owner>-<repo>-<short sha>`). */
  topDirectory: string | undefined;
}

/** Gunzip with an output cap: a bomb is `too_large` after at most `maxBytes` of output, and not gzip is `bad_archive`. */
export function gunzipLimited(data: Buffer, maxBytes: number): Promise<Buffer> {
  return new Promise((resolvePromise, reject) => {
    gunzip(data, { maxOutputLength: maxBytes }, (error, out) => {
      if (!error) return resolvePromise(out);
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ERR_BUFFER_TOO_LARGE') reject(new ArchiveError('too_large', `The archive expands to more than ${maxBytes} bytes.`));
      else reject(new ArchiveError('bad_archive', 'The download is not a valid gzip archive.'));
    });
  });
}

/** Gunzip, then extract. */
export async function extractTarball(gzipped: Buffer, dest: string, limits: ArchiveLimits = ARCHIVE_LIMITS, stop?: AbortSignal): Promise<ExtractSummary> {
  const tar = await gunzipLimited(gzipped, limits.maxExpandedBytes + 8 * 1024 * 1024);
  stop?.throwIfAborted(); // decompression takes a while; a scan stopped meanwhile writes nothing
  return extractTar(tar, dest, limits);
}

const BLOCK = 512;
const HELPER_MAX_BYTES = 64 * 1024;
const unsafe = (message: string) => new ArchiveError('unsafe_archive', message);
const bad = (message: string) => new ArchiveError('bad_archive', message);
const utf8 = new TextDecoder('utf-8', { fatal: true });
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u{0}-\u{1f}\u{7f}]/u;

function cString(buf: Uint8Array): Buffer {
  const end = buf.indexOf(0);
  return Buffer.from(end === -1 ? buf : buf.subarray(0, end));
}

function decodeName(bytes: Uint8Array, what: string): string {
  try {
    return utf8.decode(bytes);
  } catch {
    throw unsafe(`${what} is not valid UTF-8, so the archive was refused.`);
  }
}

/** An octal header field: digits, with spaces and NULs around. A base-256 number (a size over 8 GiB) is too large. */
function octal(field: Uint8Array, what: string): number {
  if ((field[0]! & 0x80) !== 0) throw new ArchiveError('too_large', `The archive has a ${what} too large to read.`);
  const text = Buffer.from(field).toString('latin1').replace(/[\0 ]+$/, '').replace(/^[ ]+/, '');
  if (text === '') return 0;
  if (!/^[0-7]+$/.test(text) || text.length > 12) throw bad(`The archive has an unreadable ${what}.`);
  return parseInt(text, 8);
}

function checksumOk(header: Uint8Array): boolean {
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i]!;
  return sum === octal(header.subarray(148, 156), 'checksum');
}

function isZero(block: Uint8Array): boolean {
  for (const byte of block) if (byte !== 0) return false;
  return true;
}

/** The records of a pax extended header: only `path`, `size` and `linkpath` are used. */
function paxRecords(data: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  let pos = 0;
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos);
    const length = space === -1 ? NaN : Number(Buffer.from(data.subarray(pos, space)).toString('latin1'));
    if (!Number.isInteger(length) || length < 4 || pos + length > data.length || data[pos + length - 1] !== 0x0a) throw bad('The archive has an unreadable extended header.');
    const record = data.subarray(space + 1, pos + length - 1);
    const eq = record.indexOf(0x3d);
    if (eq === -1) throw bad('The archive has an unreadable extended header.');
    out.set(Buffer.from(record.subarray(0, eq)).toString('latin1'), Buffer.from(record.subarray(eq + 1)).toString('utf8'));
    pos += length;
  }
  return out;
}

type Kind = 'file' | 'dir' | 'link';

export function extractTar(tar: Buffer, dest: string, limits: ArchiveLimits = ARCHIVE_LIMITS): ExtractSummary {
  const root = resolve(dest);
  mkdirSync(root, { recursive: true, mode: 0o755 });
  const summary: ExtractSummary = { files: 0, directories: 0, bytes: 0, symlinks: [], symlinkCount: 0, topDirectory: undefined };
  const kinds = new Map<string, Kind>();
  let top: string | undefined;
  let entries = 0;
  let offset = 0;
  let pax: Map<string, string> | undefined;
  let longName: string | undefined;

  while (offset + BLOCK <= tar.length) {
    const header = tar.subarray(offset, offset + BLOCK);
    if (isZero(header)) break;
    if (!checksumOk(header)) throw bad('The archive has a header with a wrong checksum.');
    offset += BLOCK;

    const typeByte = header[156]!;
    const type = typeByte === 0 ? '0' : String.fromCharCode(typeByte);
    const helper = type === 'x' || type === 'g' || type === 'L' || type === 'K';
    let size = octal(header.subarray(124, 136), 'size');
    if (!helper && pax?.has('size')) {
      size = Number(pax.get('size'));
      if (!Number.isSafeInteger(size) || size < 0) throw bad('The archive has an unreadable size.');
    }
    if (helper ? size > HELPER_MAX_BYTES : size > limits.maxFileBytes) {
      throw helper ? bad('The archive has an oversized extended header.') : new ArchiveError('too_large', `The archive holds a file larger than ${limits.maxFileBytes} bytes.`);
    }
    const hasData = type === '0' || helper || type === '7';
    if (hasData && offset + size > tar.length) throw bad('The archive is cut short.');
    const data = hasData ? tar.subarray(offset, offset + size) : tar.subarray(offset, offset);
    if (hasData) offset += Math.ceil(size / BLOCK) * BLOCK;

    if (type === 'x') {
      pax = paxRecords(data);
      continue;
    }
    if (type === 'g') {
      paxRecords(data);
      continue;
    }
    if (type === 'L') {
      longName = decodeName(cString(data), 'A long file name');
      continue;
    }
    if (type === 'K') continue;

    if (++entries > limits.maxEntries) throw new ArchiveError('too_large', `The archive has more than ${limits.maxEntries} entries.`);

    // The name: a pax path, then a GNU long name, then the ustar prefix and name.
    let name: string;
    if (pax?.has('path')) name = pax.get('path')!;
    else if (longName !== undefined) name = longName;
    else {
      const base = decodeName(cString(header.subarray(0, 100)), 'A file name');
      const ustar = Buffer.from(header.subarray(257, 262)).toString('latin1') === 'ustar';
      const prefix = ustar ? decodeName(cString(header.subarray(345, 500)), 'A file name prefix') : '';
      name = prefix ? `${prefix}/${base}` : base;
    }
    const linkTarget = pax?.get('linkpath') ?? Buffer.from(cString(header.subarray(157, 257))).toString('utf8');
    pax = undefined;
    longName = undefined;

    const isDir = type === '5';
    const isFile = type === '0';
    const isLink = type === '2';
    if (!isDir && !isFile && !isLink) throw unsafe(`The archive holds an entry of type "${type}" (a hard link, device, fifo or unknown type), so it was refused.`);

    const parts = checkedParts(name, isDir, limits);
    if (top === undefined) {
      if (parts.length === 1 && !isDir) throw unsafe('The archive has a file outside the repository directory.');
      top = parts[0]!;
    } else if (parts[0] !== top) {
      throw unsafe('The archive has an entry outside the repository directory.');
    }
    const rel = parts.slice(1);
    if (rel.length === 0) {
      if (!isDir) throw unsafe('The archive has a file where its top directory should be.');
      continue;
    }
    if (rel.length > limits.maxDepth + 1) throw unsafe('The archive has a path nested too deeply.');

    const key = rel.join('/');
    // Nothing may be written under a file or a link, and nothing may be named twice.
    for (let i = 1; i < rel.length; i++) {
      const ancestor = kinds.get(rel.slice(0, i).join('/'));
      if (ancestor === 'file' || ancestor === 'link') throw unsafe('The archive writes below a file or a link, so it was refused.');
    }
    const existing = kinds.get(key);
    if (existing !== undefined && !(existing === 'dir' && isDir)) throw unsafe('The archive names one path twice, so it was refused.');

    const target = resolve(root, ...rel);
    if (!target.startsWith(root + sep)) throw unsafe('The archive has a path that leaves the extraction directory.');

    if (isLink) {
      summary.symlinkCount++;
      if (summary.symlinks.length < limits.maxSymlinksListed) summary.symlinks.push({ path: key, target: linkTarget.slice(0, 200) });
      kinds.set(key, 'link');
      continue;
    }
    try {
      for (let i = 1; i < rel.length; i++) {
        const prefix = rel.slice(0, i).join('/');
        if (!kinds.has(prefix)) kinds.set(prefix, 'dir');
      }
      if (isDir) {
        mkdirSync(target, { recursive: true, mode: 0o755 });
        kinds.set(key, 'dir');
        summary.directories++;
      } else {
        summary.bytes += size;
        if (summary.bytes > limits.maxExpandedBytes) throw new ArchiveError('too_large', `The archive holds more than ${limits.maxExpandedBytes} bytes of files.`);
        mkdirSync(dirname(target), { recursive: true, mode: 0o755 });
        writeFileSync(target, data, { flag: 'wx', mode: 0o644 });
        kinds.set(key, 'file');
        summary.files++;
      }
    } catch (error) {
      if (error instanceof ArchiveError) throw error;
      throw unsafe(`The archive could not be extracted (${(error as NodeJS.ErrnoException).code ?? 'file system error'}), so it was refused.`);
    }
  }
  summary.topDirectory = top;
  return summary;
}

/** The components of an entry's name, checked; the first is the top directory. */
function checkedParts(name: string, isDir: boolean, limits: ArchiveLimits): string[] {
  if (name === '' || CONTROL.test(name)) throw unsafe('The archive has a name with a control character or no name at all, so it was refused.');
  if (name.includes('\\')) throw unsafe('The archive has a name with a backslash, so it was refused.');
  if (Buffer.byteLength(name) > limits.maxPathBytes) throw unsafe('The archive has a path that is too long, so it was refused.');
  const trimmed = isDir && name.endsWith('/') ? name.slice(0, -1) : name;
  const parts = trimmed.split('/');
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') throw unsafe('The archive has an absolute path or a path with an empty, "." or ".." component, so it was refused.');
    if (Buffer.byteLength(part) > limits.maxComponentBytes) throw unsafe('The archive has a name that is too long, so it was refused.');
  }
  if (/^[A-Za-z]:/.test(parts[0]!)) throw unsafe('The archive has a drive-letter path, so it was refused.');
  if (!isDir && name.endsWith('/')) throw unsafe('The archive has a file whose name ends in a slash, so it was refused.');
  return parts;
}

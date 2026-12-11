// TEST ONLY. Builds tar archives in memory the way GitHub's tarball endpoint does (ustar, a pax
// global header, one top directory), and hostile ones: path traversal, absolute paths, links,
// device nodes, oversized headers, truncated data. Nothing here touches the file system.
import { gzipSync } from 'node:zlib';

export interface TarEntry {
  name: string;
  /** Type flag: '0' file (default), '5' directory, '1' hard link, '2' symlink, '3' char device, '4' block device, '6' fifo, 'x' pax, 'g' pax global, 'L' GNU long name. */
  type?: string;
  data?: string | Buffer;
  linkname?: string;
  /** The size written in the header (defaults to the data's length): a lie makes a bomb or a truncated archive. */
  size?: number;
  mode?: number;
  prefix?: string;
  /** Write the name field as these raw bytes (for invalid UTF-8). */
  rawName?: Buffer;
  /** Skip the checksum, writing a wrong one. */
  badChecksum?: boolean;
}

const BLOCK = 512;

function octal(value: number, width: number): string {
  return value.toString(8).padStart(width - 1, '0') + '\0';
}

function field(buf: Buffer, offset: number, length: number, text: string): void {
  Buffer.from(text, 'utf8').copy(buf, offset, 0, length);
}

export function header(entry: TarEntry): Buffer {
  const data = entry.data === undefined ? Buffer.alloc(0) : Buffer.from(entry.data);
  const buf = Buffer.alloc(BLOCK);
  if (entry.rawName) entry.rawName.copy(buf, 0, 0, 100);
  else field(buf, 0, 100, entry.name);
  field(buf, 100, 8, octal(entry.mode ?? 0o644, 8));
  field(buf, 108, 8, octal(0, 8));
  field(buf, 116, 8, octal(0, 8));
  field(buf, 124, 12, octal(entry.size ?? data.length, 12));
  field(buf, 136, 12, octal(0, 12));
  buf.fill(0x20, 148, 156);
  field(buf, 156, 1, entry.type ?? '0');
  if (entry.linkname) field(buf, 157, 100, entry.linkname);
  field(buf, 257, 6, 'ustar\0');
  field(buf, 263, 2, '00');
  if (entry.prefix) field(buf, 345, 155, entry.prefix);
  let sum = 0;
  for (const byte of buf) sum += byte;
  field(buf, 148, 8, entry.badChecksum ? '0000000\0' : `${sum.toString(8).padStart(6, '0')}\0 `);
  return buf;
}

function padded(data: Buffer): Buffer {
  const rest = data.length % BLOCK;
  return rest === 0 ? data : Buffer.concat([data, Buffer.alloc(BLOCK - rest)]);
}

/** One pax record, `<length> <key>=<value>\n`, where the length counts itself. */
export function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`;
  let length = Buffer.byteLength(body) + 1;
  while (String(length).length + Buffer.byteLength(body) !== length) length = String(length).length + Buffer.byteLength(body);
  return `${length}${body}`;
}

export function tar(entries: TarEntry[], options: { end?: boolean } = {}): Buffer {
  const parts: Buffer[] = [];
  for (const entry of entries) {
    parts.push(header(entry));
    if (entry.data !== undefined && (entry.type ?? '0') !== '5') parts.push(padded(Buffer.from(entry.data)));
  }
  if (options.end !== false) parts.push(Buffer.alloc(BLOCK * 2));
  return Buffer.concat(parts);
}

export const gz = (buf: Buffer): Buffer => gzipSync(buf);

/** The directory GitHub wraps a tarball in: `<owner>-<repo>-<short sha>`. */
export const TOP = 'acme-widgets-1a2b3c4';

/** A tarball as GitHub makes it: a pax global header, the top directory, then the repository's files. */
export function repoEntries(files: Record<string, string | Buffer>, top = TOP): TarEntry[] {
  const entries: TarEntry[] = [
    { name: 'pax_global_header', type: 'g', data: paxRecord('comment', '1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b') },
    { name: `${top}/`, type: '5', mode: 0o755 },
  ];
  const dirs = new Set<string>();
  for (const path of Object.keys(files)) {
    const parts = path.split('/');
    for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join('/'));
  }
  for (const dir of [...dirs].sort()) entries.push({ name: `${top}/${dir}/`, type: '5', mode: 0o755 });
  for (const [path, data] of Object.entries(files)) entries.push({ name: `${top}/${path}`, data, mode: path.endsWith('.sh') ? 0o755 : 0o644 });
  return entries;
}

export const repoTar = (files: Record<string, string | Buffer>, extra: TarEntry[] = [], top = TOP): Buffer => tar([...repoEntries(files, top), ...extra]);
export const repoTgz = (files: Record<string, string | Buffer>, extra: TarEntry[] = [], top = TOP): Buffer => gz(repoTar(files, extra, top));

/** A well-formed SKILL.md. */
export const SKILL_MD = '---\nname: format-notes\ndescription: Formats meeting notes into a short list. Use when asked to tidy notes.\n---\n# Format notes\n\nTurn the notes into bullets.\n';

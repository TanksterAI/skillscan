// Safe extraction of a repository tarball: what is written, and every hostile archive refused
// before it can write outside the temp directory, fill the disk or use up the memory.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, existsSync, lstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { ARCHIVE_LIMITS, ArchiveError, extractTar, extractTarball, gunzipLimited, type ArchiveLimits } from '../src/archive.ts';
import { SKILL_MD, TOP, gz, header, paxRecord, repoEntries, repoTar, tar, type TarEntry } from './tar.ts';

const sandboxes: string[] = [];
after(() => {
  for (const dir of sandboxes) rmSync(dir, { recursive: true, force: true });
});

/** A fresh sandbox holding a sentinel file next to the extraction directory, so an escape is visible. */
function sandbox(): { parent: string; dest: string } {
  const parent = mkdtempSync(join(tmpdir(), 'skill-scan-archive-'));
  sandboxes.push(parent);
  return { parent, dest: join(parent, 'extract') };
}

function listing(dir: string, base = dir): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    const st = lstatSync(path);
    out.push(path.slice(base.length + 1) + (st.isDirectory() ? '/' : ''));
    if (st.isDirectory()) out.push(...listing(path, base));
  }
  return out;
}

const small: ArchiveLimits = { ...ARCHIVE_LIMITS, maxExpandedBytes: 64 * 1024, maxEntries: 50, maxFileBytes: 32 * 1024 };

function refuses(bytes: Buffer, code: ArchiveError['code'], limits: ArchiveLimits = small) {
  const { parent, dest } = sandbox();
  assert.throws(
    () => extractTar(bytes, dest, limits),
    (e: unknown) => e instanceof ArchiveError && e.code === code,
    `expected ${code}`,
  );
  // Nothing may exist beside the extraction directory, whatever the archive tried.
  assert.deepEqual(readdirSync(parent).filter((n) => n !== 'extract'), [], 'nothing was written outside the extraction directory');
}

test('a GitHub-shaped tarball is extracted without its top directory, with the file contents intact', () => {
  const { dest } = sandbox();
  const files = { 'SKILL.md': SKILL_MD, 'scripts/run.sh': '#!/bin/sh\necho hi\n', 'docs/deep/er/note.md': 'note\n', 'bin/blob': Buffer.from([0, 1, 2, 255]) };
  const summary = extractTar(repoTar(files), dest);
  assert.deepEqual(listing(dest), ['SKILL.md', 'bin/', 'bin/blob', 'docs/', 'docs/deep/', 'docs/deep/er/', 'docs/deep/er/note.md', 'scripts/', 'scripts/run.sh']);
  assert.equal(readFileSync(join(dest, 'SKILL.md'), 'utf8'), SKILL_MD);
  assert.deepEqual([...readFileSync(join(dest, 'bin/blob'))], [0, 1, 2, 255]);
  assert.equal(summary.files, 4);
  assert.equal(summary.directories, 5);
  assert.equal(summary.bytes, SKILL_MD.length + '#!/bin/sh\necho hi\n'.length + 'note\n'.length + 4);
  assert.deepEqual(summary.symlinks, []);
});

test('nothing it writes is executable, whatever mode the archive asks for', () => {
  const { dest } = sandbox();
  extractTar(repoTar({ 'scripts/run.sh': '#!/bin/sh\n', 'SKILL.md': SKILL_MD }), dest);
  assert.equal(statSync(join(dest, 'scripts/run.sh')).mode & 0o111, 0, 'the 0755 in the archive is not applied');
  assert.equal(statSync(join(dest, 'SKILL.md')).mode & 0o111, 0);
});

test('long names: a pax path, a GNU long name and a ustar prefix are all read', () => {
  const { dest } = sandbox();
  const long = `${'d'.repeat(60)}/${'e'.repeat(60)}/file.md`;
  const entries: TarEntry[] = [
    { name: `${TOP}/`, type: '5' },
    { name: 'PaxHeader', type: 'x', data: paxRecord('path', `${TOP}/${long}`) },
    { name: 'placeholder', data: 'pax\n' },
    { name: '././@LongLink', type: 'L', data: `${TOP}/gnu/${'g'.repeat(120)}.md\0` },
    { name: 'truncated', data: 'gnu\n' },
    { name: 'prefixed.md', prefix: `${TOP}/pre`, data: 'prefix\n' },
  ];
  extractTar(tar(entries), dest);
  assert.equal(readFileSync(join(dest, long), 'utf8'), 'pax\n');
  assert.equal(readFileSync(join(dest, 'gnu', `${'g'.repeat(120)}.md`), 'utf8'), 'gnu\n');
  assert.equal(readFileSync(join(dest, 'pre/prefixed.md'), 'utf8'), 'prefix\n');
});

test('an empty repository directory extracts to an empty directory', () => {
  const { dest } = sandbox();
  const summary = extractTar(tar(repoEntries({})), dest);
  assert.deepEqual(listing(dest), []);
  assert.equal(summary.files, 0);
});

test('path traversal is refused, in every spelling', () => {
  for (const name of [`${TOP}/../evil.md`, `${TOP}/a/../../evil.md`, `${TOP}/a/b/../../../evil.md`, `${TOP}/..`, `../${TOP}/x`, `${TOP}/./../evil.md`, `${TOP}/a/..`]) {
    refuses(tar([...repoEntries({}), { name, data: 'x' }]), 'unsafe_archive');
  }
});

test('absolute paths, empty components, drive letters and backslashes are refused', () => {
  for (const name of ['/etc/cron.d/evil', `/${TOP}/x.md`, `${TOP}//x.md`, `${TOP}/a//b.md`, 'C:/Windows/evil.md', `${TOP}\\..\\evil.md`, `${TOP}/a\\b.md`]) {
    refuses(tar([...repoEntries({}), { name, data: 'x' }]), 'unsafe_archive');
  }
});

test('names with control characters, a NUL, or bytes that are not UTF-8 are refused', () => {
  for (const name of [`${TOP}/a\nb.md`, `${TOP}/a\u{7}b.md`, `${TOP}/a\u{7f}b.md`]) refuses(tar([...repoEntries({}), { name, data: 'x' }]), 'unsafe_archive');
  const bad = Buffer.concat([Buffer.from(`${TOP}/`), Buffer.from([0xff, 0xfe, 0x41])]);
  refuses(tar([...repoEntries({}), { name: 'x', rawName: bad, data: 'x' }]), 'unsafe_archive');
  refuses(tar([...repoEntries({}), { name: 'pax', type: 'x', data: paxRecord('path', `${TOP}/a\u{0}b`) }, { name: 'x', data: 'x' }]), 'unsafe_archive');
});

test('too long a path, a component or a depth is refused', () => {
  refuses(tar([...repoEntries({}), { name: 'x', type: 'x', data: paxRecord('path', `${TOP}/${'a'.repeat(256)}`) }, { name: 'x', data: 'x' }]), 'unsafe_archive');
  refuses(tar([...repoEntries({}), { name: 'x', type: 'x', data: paxRecord('path', `${TOP}/${Array.from({ length: 200 }, () => 'abcdefgh').join('/')}`) }, { name: 'x', data: 'x' }]), 'unsafe_archive');
  refuses(tar([...repoEntries({}), { name: 'x', type: 'x', data: paxRecord('path', `${TOP}/${Array.from({ length: ARCHIVE_LIMITS.maxDepth + 1 }, () => 'd').join('/')}/f`) }, { name: 'x', data: 'x' }]), 'unsafe_archive');
});

test('symlinks are never created: they are listed, and the scan goes on', () => {
  const { parent, dest } = sandbox();
  const summary = extractTar(repoTar({ 'SKILL.md': SKILL_MD }, [{ name: `${TOP}/link`, type: '2', linkname: '../../../etc' }, { name: `${TOP}/loop`, type: '2', linkname: '.' }]), dest);
  assert.deepEqual(listing(dest), ['SKILL.md']);
  assert.deepEqual(summary.symlinks, [{ path: 'link', target: '../../../etc' }, { path: 'loop', target: '.' }]);
  assert.equal(summary.symlinkCount, 2);
  assert.deepEqual(readdirSync(parent), ['extract']);
});

test('a path through a symlink the archive named is refused: nothing can be written through a link', () => {
  refuses(repoTar({}, [{ name: `${TOP}/link`, type: '2', linkname: '/etc' }, { name: `${TOP}/link/passwd`, data: 'x' }]), 'unsafe_archive');
  refuses(repoTar({}, [{ name: `${TOP}/link`, type: '2', linkname: '/etc' }, { name: `${TOP}/link/`, type: '5' }]), 'unsafe_archive');
  refuses(repoTar({}, [{ name: `${TOP}/link`, type: '2', linkname: '/etc' }, { name: `${TOP}/link`, data: 'x' }]), 'unsafe_archive');
});

test('hard links, devices and fifos are refused; so is a type this reader does not know', () => {
  for (const type of ['1', '3', '4', '6', '7', 'Z']) refuses(repoTar({}, [{ name: `${TOP}/x`, type, linkname: `${TOP}/SKILL.md` }]), 'unsafe_archive');
});

test('a file named twice, a file that is also a directory, and a file under a file are refused', () => {
  refuses(repoTar({ 'a.md': '1' }, [{ name: `${TOP}/a.md`, data: '2' }]), 'unsafe_archive');
  refuses(repoTar({ 'a': '1' }, [{ name: `${TOP}/a/`, type: '5' }]), 'unsafe_archive');
  refuses(repoTar({ 'a': '1' }, [{ name: `${TOP}/a/b.md`, data: '2' }]), 'unsafe_archive');
  refuses(tar([...repoEntries({}), { name: `${TOP}/d/`, type: '5' }, { name: `${TOP}/d`, data: 'x' }]), 'unsafe_archive');
});

test('an entry outside the top directory, a second top directory, or a file at the top is refused', () => {
  refuses(tar([...repoEntries({}), { name: 'other-top/x.md', data: 'x' }]), 'unsafe_archive');
  refuses(tar([...repoEntries({}), { name: 'loose.md', data: 'x' }]), 'unsafe_archive');
  refuses(tar([{ name: 'a.md', data: 'x' }]), 'unsafe_archive');
});

test('an archive with more entries than the cap is too large, before most of it is read', () => {
  const files: Record<string, string> = {};
  for (let i = 0; i < small.maxEntries + 5; i++) files[`f${i}.md`] = '';
  refuses(repoTar(files), 'too_large');
});

test('expanded size: a file over the file cap, a total over the cap, and a header that lies about its size', () => {
  refuses(repoTar({ 'big.bin': Buffer.alloc(small.maxFileBytes + 1) }), 'too_large');
  const files: Record<string, Buffer> = {};
  for (let i = 0; i < 4; i++) files[`part${i}.bin`] = Buffer.alloc(small.maxFileBytes - 1);
  refuses(repoTar(files), 'too_large');
  refuses(tar([...repoEntries({}), { name: `${TOP}/liar.bin`, size: 8 * 10 ** 9, data: 'tiny' }], { end: false }), 'too_large');
});

test('a tar cut short, a wrong checksum and a header of garbage are refused as a bad archive', () => {
  const whole = repoTar({ 'SKILL.md': SKILL_MD });
  refuses(whole.subarray(0, whole.length - 1024 - 450), 'bad_archive');
  refuses(tar([...repoEntries({}), { name: `${TOP}/x.md`, data: 'x', badChecksum: true }]), 'bad_archive');
  refuses(Buffer.alloc(512, 0x41), 'bad_archive');
});

test('no tar block at all is an empty repository, not a crash', () => {
  const { dest } = sandbox();
  assert.equal(extractTar(Buffer.alloc(0), dest).files, 0);
  assert.equal(extractTar(Buffer.alloc(1024), dest).files, 0);
});

test('a header whose size field is not a number is refused', () => {
  const block = header({ name: `${TOP}/x.md`, data: 'x' });
  block.write('zzzzzzzzzzz\0', 124, 12, 'latin1');
  let sum = 0;
  block.fill(0x20, 148, 156);
  for (const byte of block) sum += byte;
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'latin1');
  refuses(Buffer.concat([tar(repoEntries({})).subarray(0, 1024), block, Buffer.alloc(1024)]), 'bad_archive');
});

test('gunzipLimited: a gzip bomb is stopped at the cap, and a non-gzip body is a bad archive', async () => {
  const bomb = gzipSync(Buffer.alloc(8 * 1024 * 1024));
  assert.ok(bomb.length < 20 * 1024, 'the bomb is tiny compressed');
  await assert.rejects(gunzipLimited(bomb, 1024 * 1024), (e: unknown) => e instanceof ArchiveError && e.code === 'too_large');
  assert.equal((await gunzipLimited(gzipSync(Buffer.from('ok')), 1024)).toString(), 'ok');
  await assert.rejects(gunzipLimited(Buffer.from('this is not gzip'), 1024), (e: unknown) => e instanceof ArchiveError && e.code === 'bad_archive');
  await assert.rejects(gunzipLimited(gzipSync(Buffer.from('truncated')).subarray(0, 12), 1024), (e: unknown) => e instanceof ArchiveError && e.code === 'bad_archive');
});

test('extractTarball: gzip and tar together, with the compressed size on the summary', async () => {
  const { dest } = sandbox();
  const bytes = gz(repoTar({ 'SKILL.md': SKILL_MD }));
  const summary = await extractTarball(bytes, dest);
  assert.equal(summary.files, 1);
  assert.equal(existsSync(join(dest, 'SKILL.md')), true);
  const bomb = { ...ARCHIVE_LIMITS, maxExpandedBytes: 4096 };
  await assert.rejects(extractTarball(gz(repoTar({ 'a.bin': Buffer.alloc(10_000) })), sandbox().dest, bomb), (e: unknown) => e instanceof ArchiveError && e.code === 'too_large');
});

test('the default limits are the documented ones', () => {
  assert.deepEqual(ARCHIVE_LIMITS, { maxCompressedBytes: 20 * 1024 * 1024, maxExpandedBytes: 64 * 1024 * 1024, maxEntries: 5000, maxFileBytes: 32 * 1024 * 1024, maxDepth: 30, maxPathBytes: 1024, maxComponentBytes: 255, maxSymlinksListed: 50 });
});

test('a drive-letter wrapper directory is refused too, even when nothing else in the archive is wrong', () => {
  refuses(tar([{ name: 'C:/SKILL.md', data: 'x' }]), 'unsafe_archive');
});

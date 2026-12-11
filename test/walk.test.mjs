import test from 'node:test';
import assert from 'node:assert/strict';
import { collect } from '../src/walk.mjs';
import { tree } from './helpers.mjs';

test('collect returns sorted, relative, forward-slash paths with head bytes', () => {
  const d = tree({ 'b.txt': 'b', 'a/z.md': 'z', 'a/y.md': 'y' });
  const r = collect(d, {});
  assert.deepEqual(r.files.map((f) => f.rel), ['a/y.md', 'a/z.md', 'b.txt']);
  assert.ok(Buffer.isBuffer(r.files[0].head));
  assert.equal(r.files[0].text, 'y');
});
test('binary files have no text', () => {
  const d = tree({ 'x.bin': Buffer.from([0, 1, 2, 3]) });
  const f = collect(d, {}).files[0];
  assert.equal(f.isBinary, true);
  assert.equal(f.text, null);
});
test('depth cap', () => {
  const d = tree({ 'a/b/c/d/e/f.txt': 'x' });
  const r = collect(d, { maxDepth: 2 });
  assert.ok(r.skipped.some((s) => s.reason === 'max-depth'));
});
test('total byte budget', () => {
  const d = tree({ 'a.txt': 'x'.repeat(600), 'b.txt': 'x'.repeat(600) });
  const r = collect(d, { maxTotalBytes: 1000 });
  assert.ok(r.skipped.some((s) => s.reason === 'total-bytes'));
});
test('CRLF/CR lines keep numbering via split helper', async () => {
  const { splitLines } = await import('../src/util.mjs');
  assert.deepEqual(splitLines('a\r\nb\rc\nd'), ['a', 'b', 'c', 'd']);
});

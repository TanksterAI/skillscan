// Pre-publication hygiene: no secrets, personal addresses, local absolute paths or session identifiers in any committed file.
// Patterns are assembled from fragments so this file does not match itself.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['.git', 'node_modules', 'malicious-skill']); // malicious-skill is generated, never committed
const files = [];
(function walk(d) {
  for (const n of readdirSync(d)) {
    if (SKIP_DIRS.has(n)) continue;
    const p = join(d, n);
    statSync(p).isDirectory() ? walk(p) : files.push(p);
  }
})(root);

const j = (...parts) => new RegExp(parts.join(''));
const FORBIDDEN = [
  ['local absolute path', j('/(?:ho', 'me|ro', 'ot|Us', 'ers|ses', 'sions|mn', 't/user)/[A-Za-z0-9._-]+')],
  ['scratch or sandbox path', j('scratch', 'pad|/mnt/user', '-data|/mnt/skil', 'ls')],
  ['session identifier or session link', j('session', '_[A-Za-z0-9]{8,}|claude\\.ai/(?:code|chat|artifact)')],
  ['email address', /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/],
  ['GitHub token', j('\\b(?:gh[pousr]|github_pat', ')_[A-Za-z0-9_]{20,}')],
  ['AWS access key id', j('\\bAK', 'IA[0-9A-Z]{16}\\b')],
  ['private key block', j('-----BEGIN [A-Z ]*PRIV', 'ATE KEY-----')],
  ['Slack token', j('\\bxox[abposr]', '-[A-Za-z0-9-]{10,}')]
];
// A URL with credentials-style userinfo (https://github.com@evil.test/) is a hostile test string, not an address.
const strip = (s) => s.replace(/https?:\/\/[\w.-]+@/g, 'https://');

test('repository has files to check', () => assert.ok(files.length > 30));
for (const [label, re] of FORBIDDEN) {
  test(`no ${label} in any committed file`, () => {
    const hits = [];
    for (const p of files) {
      const text = strip(readFileSync(p, 'utf8'));
      const m = re.exec(text);
      if (m) hits.push(`${relative(root, p)}: ${m[0].slice(0, 40)}`);
    }
    assert.deepEqual(hits, []);
  });
}

// Raw invisible or bidirectional characters must never be committed: GitHub shows a warning banner for them and a scanner
// run over this repository would flag them. Build such characters from code points (String.fromCodePoint or the \u{...} form).
const INVISIBLE_RE = /[\p{Default_Ignorable_Code_Point}\u{200E}\u{200F}\u{202A}-\u{202E}\u{2066}-\u{2069}\u{061C}]/u;
test('no raw invisible, Default_Ignorable or bidirectional character in any committed file', () => {
  const hits = [];
  for (const p of files) {
    const text = readFileSync(p, 'utf8');
    let i = 0;
    for (const ch of text) { if (INVISIBLE_RE.test(ch)) { hits.push(`${relative(root, p)}: U+${ch.codePointAt(0).toString(16).toUpperCase()} at char ${i}`); break; } i++; }
  }
  assert.deepEqual(hits, []);
});

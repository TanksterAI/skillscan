// The Actor's source never starts a process, evaluates text, or imports anything it downloaded, and
// it opens connections only through one place. These are searches of the source, as a check that a
// later change does not add such a call without a test changing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { PRODUCTION } from '../src/github.ts';

const dir = new URL('../src/', import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith('.ts')).map((f) => [f, readFileSync(new URL(f, dir), 'utf8')] as const);
const code = (text: string) => text.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');

test('no source file starts a process, evaluates text or builds a function', () => {
  assert.ok(files.length >= 12);
  for (const [name, text] of files) {
    assert.doesNotMatch(code(text), /child_process|node:vm|worker_threads.*eval|(?<![.\w])(?:spawn|execFile|exec|execSync|fork|eval)\(|new Function\(/, name);
  }
});

test('no source file imports or requires anything by a name that comes from data', () => {
  for (const [name, text] of files) assert.doesNotMatch(code(text), /\bimport\(\s*[^'"\s)]|\brequire\(/, name);
  const dynamic = files.flatMap(([name, text]) => [...code(text).matchAll(/\bimport\(\s*(['"][^'"]+['"])\s*\)/g)].map((m) => `${name} ${m[1]}`));
  assert.deepEqual(dynamic, ['check-build.ts \'apify\''], 'the only dynamic import is the Apify SDK, in the build check');
});

test('GitHub is reached from one file, with no Authorization header and no other host', () => {
  const fetchers = files.filter(([, text]) => /\bfetch\(/.test(code(text))).map(([name]) => name);
  assert.deepEqual(fetchers, ['github.ts']);
  const github = code(files.find(([n]) => n === 'github.ts')![1]);
  assert.doesNotMatch(github, /authorization|bearer|GITHUB_TOKEN|process\.env/i);
  const hosts = [...new Set([...github.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1]!.toLowerCase()))].sort();
  assert.deepEqual(hosts, ['api.github.com', 'github.com'], 'the literal hosts: the API and the URL rule');
  assert.deepEqual([...PRODUCTION.hosts].sort(), ['api.github.com', 'codeload.github.com']);
  for (const [name, text] of files) if (name !== 'github.ts') assert.doesNotMatch(code(text), /\bfetch\(|node:https['"]|node:tls['"]|node:dns['"]/, name);
});

test('the only files written are inside the extraction directory, by one function', () => {
  const writers = files.filter(([, text]) => /\b(?:writeFileSync|writeFile|createWriteStream|appendFile|symlink|link|chmod|rename)\w*\(/.test(code(text))).map(([name]) => name);
  assert.deepEqual(writers, ['archive.ts']);
});

test('main.ts honours the test GitHub only through testEndpoints, told whether it runs on the platform', () => {
  const main = readFileSync(new URL('main.ts', dir), 'utf8');
  assert.ok(main.includes('testEndpoints({ isAtHome: actor.isAtHome(), env: process.env })'));
  assert.equal([...main.matchAll(/process\.env\.[A-Z_]+/g)].map((m) => m[0]).sort().join(), 'process.env.APIFY_META_ORIGIN');
});

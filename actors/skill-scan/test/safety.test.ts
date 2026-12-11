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

test('GitHub is reached from one file; the one credential it may send is the publisher\'s token, to the API origin only', () => {
  const fetchers = files.filter(([, text]) => /\bfetch\(/.test(code(text))).map(([name]) => name);
  assert.deepEqual(fetchers, ['github.ts']);
  const github = code(files.find(([n]) => n === 'github.ts')![1]);
  assert.doesNotMatch(github, /GITHUB_TOKEN|process\.env|cookie/i, 'github.ts does not read the environment or send a cookie');
  const credentialLines = github.split('\n').filter((l) => /authorization|bearer/i.test(l));
  assert.equal(credentialLines.length, 1, 'one line sends a credential');
  assert.match(credentialLines[0]!, /client\.token !== undefined && url\.origin === new URL\(client\.endpoints\.origin\)\.origin \? \{ authorization: `Bearer \$\{client\.token\}` \}/, 'only with a token, and only to the API origin');
  for (const [name, text] of files) if (name !== 'github.ts') assert.doesNotMatch(code(text), /authorization|bearer/i, name);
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

test('the GitHub token is read in one place and never reaches a log, a status or a result', () => {
  const readers = files.filter(([, text]) => /GITHUB_TOKEN/.test(code(text))).map(([name]) => name);
  assert.deepEqual(readers, ['token.ts'], 'only token.ts names the variable');
  const main = code(readFileSync(new URL('main.ts', dir), 'utf8'));
  assert.ok(main.includes('readGithubToken(process.env)'));
  // main.ts logs only whether there is a token, through describeToken, and the problem text, which names no part of the value.
  for (const line of main.split('\n').filter((l) => /\b(?:warn|log\.\w+)\(/.test(l))) assert.doesNotMatch(line, /github\.token(?!\))|githubToken/, `a log line must not carry the token: ${line.trim()}`);
  for (const [name, text] of files) if (name !== 'github.ts' && name !== 'scan.ts' && name !== 'token.ts' && name !== 'main.ts' && name !== 'standby.ts') assert.doesNotMatch(code(text), /\.token\b|githubToken/, name);
  assert.doesNotMatch(code(files.find(([n]) => n === 'token.ts')![1]), /\b(?:log|warn|console)\b[.(]/, 'token.ts has no log call');
});

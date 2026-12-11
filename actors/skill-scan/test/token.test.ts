// The optional GitHub token: what is read from the environment, what is ignored, and what may be said about it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, beforeEach } from 'node:test';
import { GithubError, PRODUCTION, downloadTarball, fetchCommitStats, fetchOwner, fetchRepo, type GithubClient } from '../src/github.ts';
import { skillScan } from '../src/scan.ts';
import { GITHUB_TOKEN_ENV, describeToken, readGithubToken } from '../src/token.ts';
import { FakeGithub } from './fake-github.ts';
import { SKILL_MD, repoTgz } from './tar.ts';

const classic = 'ghp_' + 'aB3'.repeat(12);
const fineGrained = 'github_pat_' + 'A1b2C3d4E5'.repeat(8);

test('the variable is GITHUB_TOKEN', () => {
  assert.equal(GITHUB_TOKEN_ENV, 'GITHUB_TOKEN');
});

test('a classic token and a fine-grained token are read, trimmed', () => {
  assert.deepEqual(readGithubToken({ GITHUB_TOKEN: classic }), { token: classic });
  assert.deepEqual(readGithubToken({ GITHUB_TOKEN: `  ${fineGrained}\n` }), { token: fineGrained });
});

test('unset, empty or blank is no token and no problem', () => {
  for (const env of [{}, { GITHUB_TOKEN: undefined }, { GITHUB_TOKEN: '' }, { GITHUB_TOKEN: '   ' }]) assert.deepEqual(readGithubToken(env), { problem: undefined });
});

test('a value that is not shaped like a token is ignored, with a problem that never repeats the value', () => {
  for (const bad of ['short', 'has a space in the middle of it 1234567890', `${classic}\nX-Evil: 1`, `${classic}\rx`, 'ghp_' + 'é'.repeat(30), 'x'.repeat(300), `Bearer ${classic}`]) {
    const read = readGithubToken({ GITHUB_TOKEN: bad });
    assert.equal(read.token, undefined, JSON.stringify(bad));
    assert.match(String(read.problem), /not in the shape of a GitHub token/);
    assert.ok(!String(read.problem).includes(bad.trim()) || bad.trim() === '', 'the value is not repeated');
  }
});

test('describeToken says whether there is a token and never any part of it', () => {
  assert.equal(describeToken(undefined), 'no GitHub token');
  assert.equal(describeToken(classic), 'a GitHub token');
  assert.ok(!describeToken(classic).includes('ghp_'));
});

// --- What the token does in requests ----------------------------------------------------------

const github = await new FakeGithub().start();
const tmp = mkdtempSync(join(tmpdir(), 'skill-scan-token-'));
after(async () => {
  await github.stop();
  rmSync(tmp, { recursive: true, force: true });
});
beforeEach(() => {
  github.seen.length = 0;
  github.override = undefined;
  github.repos.clear();
  github.add({ owner: 'acme', name: 'widgets', tarball: repoTgz({ 'SKILL.md': SKILL_MD }) });
});

const TOKEN = 'ghp_' + 'Tq7'.repeat(12);
const client = (over: Partial<GithubClient> = {}): GithubClient => ({ endpoints: github.endpoints, fetch, deadline: Date.now() + 20_000, now: Date.now, ...over });

test('with a token, the API host gets an Authorization header and the download host never does', async () => {
  const seen: Array<[string, string | null]> = [];
  const stub = (async (input: URL | string, init?: RequestInit) => {
    const url = new URL(String(input));
    seen.push([url.host, new Headers(init?.headers).get('authorization')]);
    if (url.host === 'api.github.com') return new Response(null, { status: 302, headers: { location: 'https://codeload.github.com/acme/widgets/legacy.tar.gz/main' } });
    return new Response(Buffer.from('x'), { status: 200 });
  }) as typeof fetch;
  await downloadTarball(client({ endpoints: PRODUCTION, fetch: stub, token: TOKEN }), 'acme', 'widgets', undefined, 1024);
  assert.deepEqual(seen, [['api.github.com', `Bearer ${TOKEN}`], ['codeload.github.com', null]]);
});

test('without a token no request carries an Authorization header, whatever the host', async () => {
  const seen: Array<string | null> = [];
  const stub = (async (input: URL | string, init?: RequestInit) => {
    seen.push(new Headers(init?.headers).get('authorization'));
    return String(input).startsWith('https://api.github.com/repos/acme/widgets/tarball') ? new Response(null, { status: 302, headers: { location: 'https://codeload.github.com/x' } }) : new Response(Buffer.from('x'), { status: 200 });
  }) as typeof fetch;
  await downloadTarball(client({ endpoints: PRODUCTION, fetch: stub }), 'acme', 'widgets', undefined, 1024);
  assert.deepEqual(seen, [null, null]);
});

test('a token is sent on every metadata request to the API, and a GitHub error never repeats it', async () => {
  const authed = client({ token: TOKEN });
  await fetchRepo(authed, 'acme', 'widgets');
  await fetchOwner(authed, 'acme');
  await fetchCommitStats(authed, 'acme', 'widgets', undefined);
  assert.ok(github.seen.length >= 3);
  for (const s of github.seen) assert.equal(s.headers.authorization, `Bearer ${TOKEN}`, s.url);
  github.override = (_req, res) => (res.writeHead(403, { 'x-ratelimit-remaining': '0' }).end(`rate limited for ${TOKEN}`), true);
  await assert.rejects(fetchRepo(authed, 'acme', 'widgets'), (e: unknown) => e instanceof GithubError && e.code === 'github_rate_limited' && !e.message.includes(TOKEN));
});

test('a 403 without rate-limit headers is repo_unavailable, in words that also allow for a temporary limit', async () => {
  github.override = (_req, res) => (res.writeHead(403, { 'content-type': 'application/json' }).end('{"message":"x"}'), true);
  await assert.rejects(fetchRepo(client(), 'acme', 'widgets'), (e: unknown) => e instanceof GithubError && e.code === 'repo_unavailable' && /status 403/.test(e.message) && /limiting requests for a while/.test(e.message));
});

test('with a GitHub token the scan sends it to the API and it appears nowhere in the answer, in a success or in an error', async () => {
  const answer = await skillScan('https://github.com/acme/widgets', { endpoints: github.endpoints, tmpRoot: tmp, githubToken: TOKEN });
  assert.equal(answer.isError, false, JSON.stringify(answer.payload).slice(0, 400));
  assert.ok(github.seen.length >= 4 && github.seen.every((r) => r.headers.authorization === `Bearer ${TOKEN}`), 'sent to the API host');
  assert.ok(!JSON.stringify(answer).includes(TOKEN), 'not in the result');
  github.override = (_req, res) => (res.writeHead(403, { 'x-ratelimit-remaining': '0' }).end(), true);
  const limited = await skillScan('https://github.com/acme/widgets', { endpoints: github.endpoints, tmpRoot: tmp, githubToken: TOKEN });
  assert.equal(limited.payload.error, 'github_rate_limited');
  assert.ok(!JSON.stringify(limited).includes(TOKEN), 'not in an error');
  assert.ok(!JSON.stringify(limited).includes('unauthenticated'), 'the message does not claim the request was unauthenticated');
});

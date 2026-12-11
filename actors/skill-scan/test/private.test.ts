// A repository GitHub does not call public is never scanned or charged, whatever the credential could
// read: a publisher's token with more access than the docs ask for must not turn a private repository
// into a paid scan. GitHub's own 404 is covered in github.test.ts; this is the flag on a 200 answer.
import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { GithubError, fetchRepo, type GithubClient } from '../src/github.ts';
import { skillScan } from '../src/scan.ts';
import { FakeGithub } from './fake-github.ts';
import { SKILL_MD, repoTgz } from './tar.ts';

const github = await new FakeGithub().start();
const tmp = mkdtempSync(join(tmpdir(), 'skill-scan-private-'));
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

const client = (): GithubClient => ({ endpoints: github.endpoints, fetch, deadline: Date.now() + 20_000, now: Date.now });

/** Answers the repository's metadata with `extra` merged over a normal public answer. */
function served(extra: Record<string, unknown>) {
  github.override = (_req: IncomingMessage, res: ServerResponse, path: string) => {
    if (path !== '/repos/acme/widgets') return false;
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ full_name: 'acme/widgets', default_branch: 'main', private: false, owner: { type: 'User' }, ...extra }));
    return true;
  };
}

const notFound = (promise: Promise<unknown>) => assert.rejects(promise, (e: unknown) => e instanceof GithubError && e.code === 'repo_not_found');

test('a repository GitHub flags private, or whose visibility is not public, is repo_not_found', async () => {
  for (const extra of [{ private: true }, { private: true, visibility: 'private' }, { private: false, visibility: 'internal' }, { private: false, visibility: 'private' }, { visibility: 'Public ' }]) {
    served(extra);
    await notFound(fetchRepo(client(), 'acme', 'widgets'));
  }
});

test('positive controls: a public repository is read, with or without the visibility field', async () => {
  served({ visibility: 'public' });
  assert.equal((await fetchRepo(client(), 'acme', 'widgets')).fullName, 'acme/widgets');
  served({});
  assert.equal((await fetchRepo(client(), 'acme', 'widgets')).fullName, 'acme/widgets');
});

test('a private repository is a free error, and nothing more than its metadata is asked for', async () => {
  served({ private: true });
  const answer = await skillScan('https://github.com/acme/widgets', { endpoints: github.endpoints, tmpRoot: tmp });
  assert.equal(answer.isError, true);
  assert.equal(answer.payload.error, 'repo_not_found');
  assert.equal(answer.payload.charged, false);
  assert.match(String(answer.payload.message), /not public/);
  assert.deepEqual(github.paths(), ['/repos/acme/widgets'], 'no owner, no commits, no archive');
  assert.deepEqual(readdirSync(tmp), []);
  // Positive control: the same repository, public, is scanned.
  served({ private: false });
  const scanned = await skillScan('https://github.com/acme/widgets', { endpoints: github.endpoints, tmpRoot: tmp });
  assert.equal(scanned.isError, false, JSON.stringify(scanned.payload).slice(0, 300));
});

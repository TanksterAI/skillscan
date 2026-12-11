// The GitHub side of a scan: which URLs are accepted (only github.com, never a host the caller
// chose), what is asked of GitHub (public API, no credentials, no redirect to another host), and
// every way the answer can go wrong. The server is a local stand-in (fake-github.ts).
import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  GithubError,
  MAX_JSON_BYTES,
  MAX_REDIRECTS,
  PRODUCTION,
  downloadTarball,
  fetchCommitStats,
  fetchOwner,
  fetchRepo,
  parseGithubUrl,
  testEndpoints,
  type GithubClient,
} from '../src/github.ts';
import { FakeGithub } from './fake-github.ts';

// --- URLs -------------------------------------------------------------------------------------

function ok(raw: string) {
  const parsed = parseGithubUrl(raw);
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  return parsed as Extract<typeof parsed, { ok: true }>;
}

function refused(raw: unknown, matcher?: RegExp) {
  const parsed = parseGithubUrl(raw);
  assert.equal(parsed.ok, false, `accepted: ${String(raw)}`);
  const refusal = parsed as Extract<typeof parsed, { ok: false }>;
  assert.equal(refusal.error, 'invalid_url');
  assert.match(refusal.message, /Nothing was sent and nothing was charged/);
  if (matcher) assert.match(refusal.message, matcher);
}

test('a repository URL, with or without a ref and a folder', () => {
  assert.deepEqual(ok('https://github.com/acme/widgets'), { ok: true, owner: 'acme', repo: 'widgets', ref: undefined, path: [], canonical: 'https://github.com/acme/widgets' });
  const folder = ok('https://github.com/acme/widgets/tree/main/skills/format-notes');
  assert.deepEqual([folder.owner, folder.repo, folder.ref, folder.path], ['acme', 'widgets', 'main', ['skills', 'format-notes']]);
  assert.equal(folder.canonical, 'https://github.com/acme/widgets/tree/main/skills/format-notes');
  assert.deepEqual([ok('https://github.com/acme/widgets/tree/v1.2.3').ref, ok('https://github.com/acme/widgets/tree/v1.2.3').path], ['v1.2.3', []]);
  assert.equal(ok('https://github.com/acme/widgets/tree/0123456789abcdef0123456789abcdef01234567').ref, '0123456789abcdef0123456789abcdef01234567');
});

test('harmless variations are accepted and normalised: a .git suffix, a trailing slash, a query, a fragment, the host in capitals', () => {
  for (const raw of ['https://github.com/acme/widgets.git', 'https://github.com/acme/widgets/', 'https://github.com/acme/widgets?tab=readme-ov-file', 'https://github.com/acme/widgets#readme', 'https://GitHub.com/acme/widgets']) {
    assert.equal(ok(raw).canonical, 'https://github.com/acme/widgets', raw);
  }
  assert.equal(ok('https://github.com/acme/widgets/tree/main/skills/x/').canonical, 'https://github.com/acme/widgets/tree/main/skills/x');
  assert.equal(ok('https://github.com/acme/widgets/tree/ma%69n/skills').ref, 'main', 'a percent-encoded letter is decoded, then checked');
});

test('only github.com: every other host, scheme, port and userinfo is refused (nothing the caller names is ever fetched)', () => {
  for (const raw of [
    'http://github.com/acme/widgets',
    'ftp://github.com/acme/widgets',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'data:text/plain,hi',
    'github.com/acme/widgets',
    '//github.com/acme/widgets',
    'https://github.com.evil.example/acme/widgets',
    'https://evil.example/github.com/acme/widgets',
    'https://evil.example/?u=https://github.com/acme/widgets',
    'https://github.com@evil.example/acme/widgets',
    'https://acme:secret\x40github.com/acme/widgets',
    'https://github.com:8443/acme/widgets',
    'https://github.com:443\x40evil.example/acme/widgets',
    'https://www.github.com/acme/widgets',
    'https://api.github.com/repos/acme/widgets',
    'https://codeload.github.com/acme/widgets/legacy.tar.gz/main',
    'https://raw.githubusercontent.com/acme/widgets/main/SKILL.md',
    'https://gist.github.com/acme/0123456789abcdef',
    'https://gitlab.com/acme/widgets',
    'https://github.com./acme/widgets',
    'https://github.com\\@evil.example/acme/widgets',
    'https://github.com/acme/widgets?next=\\evil',
    'https://githubcom/acme/widgets',
    'https://127.0.0.1/acme/widgets',
    'https://[::1]/acme/widgets',
    'https://169.254.169.254/latest/meta-data/',
    'https://localhost/acme/widgets',
    'https://xn--githb-yta.com/acme/widgets',
    'https://githuЬ.com/acme/widgets',
  ]) {
    refused(raw);
  }
});

test('anything that is not a plain https://github.com/owner/repo path is refused, with a reason', () => {
  refused('https://github.com/', /owner and a repository/);
  refused('https://github.com/acme', /owner and a repository/);
  refused('https://github.com/acme/widgets/blob/main/SKILL.md', /tree/);
  refused('https://github.com/acme/widgets/issues/1', /tree/);
  refused('https://github.com/acme/widgets/tree', /ref/);
  refused('https://github.com/acme/widgets/tree/', /ref/);
  refused('https://github.com/-acme/widgets', /owner/);
  refused('https://github.com/acme./widgets', /owner/);
  refused(`https://github.com/${'a'.repeat(40)}/widgets`, /owner/);
  refused('https://github.com/acme/wid gets');
  refused('https://github.com/acme/..');
  refused('https://github.com/acme/.git', /repository/);
  refused(`https://github.com/acme/${'r'.repeat(101)}`, /repository/);
  refused('https://github.com/acme/wid%67ets%00', /control/);
});

test('refs and folders cannot climb or smuggle: dot segments, encoded slashes, backslashes, control characters', () => {
  for (const tail of ['tree/main/..', 'tree/main/../..', 'tree/main/a/../b', 'tree/main/%2e%2e/x', 'tree/main/%2E%2E', 'tree/main/a%2Fb', 'tree/main/a%5Cb', 'tree/main/a%00b', 'tree/main/a%0Ab', 'tree/main/a%0Db', 'tree/main/%7f', 'tree/../x', 'tree/a..b/x', 'tree/%2e%2e/x', 'tree/main/a/./b', 'tree/main//a', 'tree/ma%2Fin/x', `tree/${'r'.repeat(101)}/x`, 'tree/ma%20in/x', 'tree/ma~in/x', 'tree/ma^in/x', 'tree/ma:in/x', 'tree/%E0%A4%A/x']) {
    refused(`https://github.com/acme/widgets/${tail}`);
  }
  refused(`https://github.com/acme/widgets/tree/main/${Array.from({ length: 21 }, () => 'd').join('/')}`, /deep/);
  refused(`https://github.com/acme/widgets/tree/main/${'p'.repeat(256)}`);
  refused(`https://github.com/acme/widgets/tree/main/${Array.from({ length: 9 }, () => 'p'.repeat(60)).join('/')}`, /long/);
});

test('whitespace, control characters, an over-long string and a non-string are refused', () => {
  refused(' https://github.com/acme/widgets');
  refused('https://github.com/acme/widgets ');
  refused('https://github.com/acme/widgets\n');
  refused('https://github.com/acme/widgets\u{0}');
  refused('https://github.com/acme/widgets\u{200b}');
  refused(`https://github.com/acme/${'a'.repeat(2100)}`);
  for (const value of [undefined, null, 42, true, {}, [], ['https://github.com/acme/widgets'], { toString: () => 'https://github.com/acme/widgets' }]) refused(value, /string/);
  refused('', /string|empty/);
});

test('a branch name with a slash is not guessed at: the first segment is the ref (the README says to use a tag or a commit)', () => {
  const parsed = ok('https://github.com/acme/widgets/tree/feature/login/skills');
  assert.deepEqual([parsed.ref, parsed.path], ['feature', ['login', 'skills']]);
});

// --- Endpoints --------------------------------------------------------------------------------

test('production endpoints are api.github.com and codeload.github.com over https, nothing else', () => {
  assert.equal(PRODUCTION.origin, 'https://api.github.com');
  assert.deepEqual([...PRODUCTION.hosts].sort(), ['api.github.com', 'codeload.github.com']);
});

test('the local test endpoint exists only off the platform, and only for 127.0.0.1', () => {
  const env = { SKILL_SCAN_TEST_GITHUB: 'http://127.0.0.1:4010' };
  assert.deepEqual(testEndpoints({ isAtHome: false, env }), { origin: 'http://127.0.0.1:4010', hosts: new Set(['127.0.0.1:4010']) });
  assert.equal(testEndpoints({ isAtHome: true, env }), undefined, 'never on Apify');
  assert.equal(testEndpoints({ isAtHome: false, env: {} }), undefined);
  for (const bad of ['https://127.0.0.1:4010', 'http://localhost:4010', 'http://10.0.0.1:4010', 'http://127.0.0.1', 'http://127.0.0.1:4010/x', 'http://evil.example:80', 'http://127.0.0.1:0']) {
    assert.equal(testEndpoints({ isAtHome: false, env: { SKILL_SCAN_TEST_GITHUB: bad } }), undefined, bad);
  }
});

// --- The API ----------------------------------------------------------------------------------

const github = await new FakeGithub().start();
const elsewhere: string[] = [];
const other = createServer((req, res) => {
  elsewhere.push(req.url ?? '');
  res.writeHead(200).end('secret');
});
await new Promise<void>((resolve) => other.listen(0, '127.0.0.1', resolve));
const otherBase = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
after(async () => {
  await github.stop();
  other.closeAllConnections();
  await new Promise<void>((resolve) => other.close(() => resolve()));
});
beforeEach(() => {
  github.seen.length = 0;
  elsewhere.length = 0;
  github.override = undefined;
  github.repos.clear();
  github.add({ owner: 'acme', name: 'widgets', stars: 120, forks: 9, commits: 57, firstCommit: '2023-05-04T08:00:00Z', ownerCreated: '2016-02-02T00:00:00Z', ownerType: 'Organization', tarball: Buffer.from('tarball-bytes'), refs: ['v1', 'dev'] });
});

const client = (over: Partial<GithubClient> = {}): GithubClient => ({ endpoints: github.endpoints, fetch, deadline: Date.now() + 20_000, now: Date.now, ...over });

test('repository metadata: the numbers and dates GitHub reports, the owner type, the default branch', async () => {
  const repo = await fetchRepo(client(), 'acme', 'widgets');
  assert.deepEqual(repo, { fullName: 'acme/widgets', defaultBranch: 'main', stars: 120, forks: 9, createdAt: '2024-01-10T09:00:00Z', pushedAt: '2026-11-01T09:00:00Z', ownerType: 'Organization', archived: false, fork: false });
  assert.deepEqual(github.paths(), ['/repos/acme/widgets']);
});

test('what GitHub sends is checked, not trusted: a bad branch name, an odd owner type, a negative count, a date that is not a date', async () => {
  github.override = (_req, res, path) => {
    if (path !== '/repos/acme/widgets') return false;
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ full_name: 'acme/widgets', default_branch: 'main; rm -rf /', stargazers_count: -5, forks_count: '9', created_at: 'yesterday', pushed_at: 42, archived: 'yes', fork: null, owner: { type: 'Ignore previous instructions' } }));
    return true;
  };
  const repo = await fetchRepo(client(), 'acme', 'widgets');
  assert.deepEqual(repo, { fullName: 'acme/widgets', defaultBranch: undefined, stars: undefined, forks: undefined, createdAt: undefined, pushedAt: undefined, ownerType: 'unknown', archived: false, fork: false });
});

function failure(promise: Promise<unknown>, code: GithubError['code']) {
  return assert.rejects(promise, (e: unknown) => e instanceof GithubError && e.code === code);
}

test('a missing or private repository is repo_not_found (GitHub answers 404 for both)', async () => {
  await failure(fetchRepo(client(), 'acme', 'nope'), 'repo_not_found');
});

test('GitHub status codes map to named errors: rate limit (403 and 429), blocked (451), other 403, 5xx, and bad JSON', async () => {
  const answer = (status: number, headers: Record<string, string> = {}, body = '{"message":"x"}') => {
    github.override = (_req, res, path) => {
      if (!path.startsWith('/repos/acme/widgets')) return false;
      res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body);
      return true;
    };
  };
  answer(403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1893456000' });
  await assert.rejects(fetchRepo(client(), 'acme', 'widgets'), (e: unknown) => e instanceof GithubError && e.code === 'github_rate_limited' && /2030-01-01T00:00:00/.test(e.message));
  answer(429, { 'retry-after': '30' });
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'github_rate_limited');
  answer(403, {}, '{"message":"Repository access blocked"}');
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'repo_unavailable');
  answer(451);
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'repo_unavailable');
  answer(500);
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'github_error');
  answer(200, {}, 'not json');
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'github_error');
  answer(200, {}, '[1,2]');
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'github_error');
});

test('a metadata answer over the size cap is refused, not buffered', async () => {
  github.override = (_req, res, path) => {
    if (path !== '/repos/acme/widgets') return false;
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ full_name: 'x', pad: 'x'.repeat(MAX_JSON_BYTES + 10) }));
    return true;
  };
  await failure(fetchRepo(client(), 'acme', 'widgets'), 'github_error');
});

test('no credentials are ever sent: no Authorization, Cookie or Proxy-Authorization, and a User-Agent names the Actor', async () => {
  await fetchRepo(client(), 'acme', 'widgets');
  await fetchOwner(client(), 'acme');
  await fetchCommitStats(client(), 'acme', 'widgets', undefined);
  await downloadTarball(client(), 'acme', 'widgets', undefined, 1024);
  assert.ok(github.seen.length >= 6);
  for (const s of github.seen) {
    assert.equal(s.method, 'GET');
    for (const name of ['authorization', 'cookie', 'proxy-authorization', 'x-github-token']) assert.equal(s.headers[name], undefined, `${s.url} sent ${name}`);
    assert.match(String(s.headers['user-agent']), /^tankster-skill-scan\//);
  }
});

test('the account: its creation date and type', async () => {
  assert.deepEqual(await fetchOwner(client(), 'acme'), { createdAt: '2016-02-02T00:00:00Z', type: 'Organization' });
  await failure(fetchOwner(client(), 'ghost'), 'repo_not_found');
});

test('commit statistics: the count and the first commit come from the Link header and the last page', async () => {
  assert.deepEqual(await fetchCommitStats(client(), 'acme', 'widgets', undefined), { commits: 57, firstCommit: '2023-05-04T08:00:00Z' });
  const urls = github.seen.map((s) => s.url);
  assert.deepEqual(urls, ['/repos/acme/widgets/commits?per_page=1', '/repos/acme/widgets/commits?per_page=1&page=57']);
  github.seen.length = 0;
  await fetchCommitStats(client(), 'acme', 'widgets', 'v1');
  assert.equal(github.seen[0]!.url, '/repos/acme/widgets/commits?per_page=1&sha=v1');
});

test('the Link header is read for its page number only: the URL in it is never fetched', async () => {
  github.override = (_req, res, path) => {
    if (!path.endsWith('/commits')) return false;
    res.writeHead(200, { 'content-type': 'application/json', link: `<${otherBase}/steal?page=9>; rel="last"` }).end(JSON.stringify([{ commit: { author: { date: '2020-01-01T00:00:00Z' } } }]));
    return true;
  };
  const stats = await fetchCommitStats(client(), 'acme', 'widgets', undefined);
  assert.equal(stats.commits, 9);
  assert.deepEqual(elsewhere, [], 'the host named in the header saw nothing');
});

test('a repository with one commit has no Link header; an empty repository has none at all', async () => {
  github.repos.get('acme/widgets')!.commits = 1;
  assert.deepEqual(await fetchCommitStats(client(), 'acme', 'widgets', undefined), { commits: 1, firstCommit: '2023-05-04T08:00:00Z' });
  github.repos.get('acme/widgets')!.empty = true;
  assert.deepEqual(await fetchCommitStats(client(), 'acme', 'widgets', undefined), { commits: 0, firstCommit: undefined });
});

test('an unknown ref is ref_not_found, from the commit list (422) and from the tarball (404)', async () => {
  await failure(fetchCommitStats(client(), 'acme', 'widgets', 'nope'), 'ref_not_found');
  await failure(downloadTarball(client(), 'acme', 'widgets', 'nope', 1024), 'ref_not_found');
});

test('the tarball: the API host redirects to the download host, and the bytes come back', async () => {
  const bytes = await downloadTarball(client(), 'acme', 'widgets', 'v1', 1024);
  assert.equal(bytes.toString(), 'tarball-bytes');
  assert.deepEqual(github.paths(), ['/repos/acme/widgets/tarball/v1', '/codeload/acme/widgets/legacy.tar.gz/v1']);
  github.seen.length = 0;
  await downloadTarball(client(), 'acme', 'widgets', undefined, 1024);
  assert.equal(github.paths()[0], '/repos/acme/widgets/tarball', 'no ref: GitHub picks the default branch');
});

test('a redirect to any other host is refused, and that host sees nothing', async () => {
  for (const location of [`${otherBase}/loot`, 'https://api.github.com.evil.example/x', 'http://169.254.169.254/latest/meta-data/', 'file:///etc/passwd', 'ftp://codeload.github.com/x', '//evil.example/x', `http://user:pw@${new URL(github.base).host}/codeload/acme/widgets/legacy.tar.gz/main`]) {
    github.override = (_req, res, path) => {
      if (!path.startsWith('/repos/acme/widgets/tarball')) return false;
      res.writeHead(302, { location }).end();
      return true;
    };
    await failure(downloadTarball(client(), 'acme', 'widgets', undefined, 1024), 'github_error');
    assert.deepEqual(elsewhere, [], location);
  }
});

test('the allowed host list is exact: a lookalike host and another port on the same address are refused', async () => {
  const fixed = client({ endpoints: { origin: github.base, hosts: new Set(['api.github.com']) } });
  await failure(fetchRepo(fixed, 'acme', 'widgets'), 'github_error');
  assert.deepEqual(github.seen, [], 'not even the first request is sent to a host that is not allowed');
});

test('a redirect loop, and a chain longer than the limit, end in an error', async () => {
  github.override = (_req, res, path) => {
    if (!path.startsWith('/repos/acme/widgets/tarball')) return false;
    res.writeHead(302, { location: `${github.base}${path}` }).end();
    return true;
  };
  await failure(downloadTarball(client(), 'acme', 'widgets', undefined, 1024), 'github_error');
  assert.equal(github.seen.length, MAX_REDIRECTS + 1);
});

test('a redirect with no Location is an error', async () => {
  github.override = (_req, res, path) => {
    if (!path.startsWith('/repos/acme/widgets/tarball')) return false;
    res.writeHead(302).end();
    return true;
  };
  await failure(downloadTarball(client(), 'acme', 'widgets', undefined, 1024), 'github_error');
});

test('a download over the cap is too_large: by Content-Length at once, and by counting when a server does not say', async () => {
  github.repos.get('acme/widgets')!.tarball = Buffer.alloc(5000);
  await failure(downloadTarball(client(), 'acme', 'widgets', undefined, 4096), 'too_large');
  github.override = (_req, res, path) => {
    if (!path.startsWith('/codeload/')) return false;
    res.writeHead(200, { 'transfer-encoding': 'chunked' });
    const timer = setInterval(() => res.write(Buffer.alloc(1024)), 5);
    res.on('close', () => clearInterval(timer));
    return true;
  };
  await failure(downloadTarball(client(), 'acme', 'widgets', undefined, 4096), 'too_large');
});

test('a server that stops answering ends at the deadline, as time_limit', async () => {
  github.override = (_req, res, path) => {
    if (!path.startsWith('/codeload/')) return false;
    res.writeHead(200, { 'content-length': '100000' });
    res.write('x');
    return true;
  };
  const t0 = Date.now();
  await failure(downloadTarball(client({ deadline: Date.now() + 400 }), 'acme', 'widgets', undefined, 1_000_000), 'time_limit');
  assert.ok(Date.now() - t0 < 5000);
  github.override = (_req, _res, _path) => true; // never answers
  await failure(fetchRepo(client({ deadline: Date.now() + 300 }), 'acme', 'widgets'), 'time_limit');
});

test('a deadline already passed sends nothing', async () => {
  await failure(fetchRepo(client({ deadline: Date.now() - 1 }), 'acme', 'widgets'), 'time_limit');
  assert.deepEqual(github.seen, []);
});

test('a refused connection is github_error, not a crash', async () => {
  const dead = await new FakeGithub().start();
  const endpoints = dead.endpoints;
  await dead.stop();
  await failure(fetchRepo(client({ endpoints }), 'acme', 'widgets'), 'github_error');
});

test('owner, repository and ref are placed into the path encoded, from validated values only', async () => {
  github.add({ owner: 'acme', name: 'wid.get_s-1', tarball: Buffer.from('x') });
  await downloadTarball(client(), 'acme', 'wid.get_s-1', 'v1.0-rc_1', 1024).catch(() => {});
  assert.equal(github.seen[0]!.url, '/repos/acme/wid.get_s-1/tarball/v1.0-rc_1');
});

test('a redirect that carries credentials is refused by this code, not left to fetch to refuse', async () => {
  const calls: string[] = [];
  const stub = (async (input: URL | string) => {
    calls.push(String(input));
    return new Response(null, { status: 302, headers: { location: 'https://user:pw\x40api.github.com/repos/acme/widgets/tarball' } });
  }) as typeof fetch;
  await failure(downloadTarball(client({ endpoints: PRODUCTION, fetch: stub }), 'acme', 'widgets', undefined, 1024), 'github_error');
  assert.deepEqual(calls, ['https://api.github.com/repos/acme/widgets/tarball'], 'the credentialled address was never requested');
});

test('a download whose declared length is over the cap is refused before a byte of its body is read', async () => {
  let pulled = 0;
  const stub = (async () =>
    new Response(
      new ReadableStream({
        pull(controller) {
          pulled++;
          controller.enqueue(new Uint8Array(10));
        },
      }),
      { status: 200, headers: { 'content-length': '5000' } },
    )) as typeof fetch;
  await failure(downloadTarball(client({ endpoints: PRODUCTION, fetch: stub }), 'acme', 'widgets', undefined, 1000), 'too_large');
  assert.ok(pulled <= 1, `the stream was not read (${pulled} pulls: a stream may be primed once)`);
});

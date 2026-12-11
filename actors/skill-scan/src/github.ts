// Everything this Actor asks of GitHub, and the one place a URL from a caller is read.
//
// The SSRF rule: a caller's URL is never fetched, and no host a caller names is ever contacted.
// parseGithubUrl accepts only `https://github.com/<owner>/<repo>[/tree/<ref>/<folder>]` and keeps
// the owner, repository, ref and folder as validated pieces. Every request is then built here, from
// a fixed origin (api.github.com) and those pieces. Redirects are followed by hand, at most
// MAX_REDIRECTS, and only to the two hosts GitHub uses (api.github.com and codeload.github.com),
// over https, with no credentials in the URL. A Link header is read for a page number and nothing
// else.
//
// What is sent: GET, with a User-Agent that names the Actor. No cookie, ever, and no credential from
// a caller or a repository. The one credential is the publisher's optional read-only GitHub token
// (token.ts), sent as an Authorization header only on a request to the API host itself, never on a
// redirect to the download host and never to a host the caller named; the Actor reads public data
// only. GitHub allows 60 unauthenticated API requests an hour per address (5,000 with a token), so
// a scan uses at most five (the repository, its owner, two commit lists and the tarball) and a
// rate-limit answer is its own named error.
//
// Everything GitHub answers is checked, not trusted: numbers must be non-negative integers, dates
// must be ISO dates, the owner type and the default branch must match a short list or a pattern.
// No free text from GitHub (a description, a name) reaches the report.
import { Buffer } from 'node:buffer';
import { cleanThirdPartyText } from './untrusted.ts';

export const USER_AGENT = 'tankster-skill-scan/0.1';
/** Redirects followed for one request: the API host to the download host takes one. */
export const MAX_REDIRECTS = 3;
/** The most bytes read from a JSON answer. */
export const MAX_JSON_BYTES = 256 * 1024;
/** The longest one request may take, whatever is left of the scan's deadline. */
export const REQUEST_TIMEOUT_MS = 20_000;
/** The most characters in a URL. */
export const MAX_URL_LENGTH = 2048;

// --- URLs -------------------------------------------------------------------------------------

export type ParsedUrl =
  | { ok: true; owner: string; repo: string; ref: string | undefined; path: string[]; canonical: string }
  | { ok: false; error: 'invalid_url'; message: string };

const refuse = (why: string): ParsedUrl => ({ ok: false, error: 'invalid_url', message: `This URL is not scanned: ${why}. Nothing was sent and nothing was charged.` });

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO = /^[A-Za-z0-9._-]{1,100}$/;
const REF = /^[A-Za-z0-9._-]{1,100}$/;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\p{Cn}]|\p{Default_Ignorable_Code_Point}/u;
const MAX_PATH_SEGMENTS = 20;
const MAX_PATH_CHARS = 500;

/**
 * The owner, repository, ref and folder of a public GitHub URL, or why it is refused. The string is
 * read as text (no URL parser, so no parser can disagree with this check about the host): it must
 * begin `https://github.com`, followed by a path, a query, a fragment or nothing. A query and a
 * fragment never affect what is fetched and are dropped.
 */
export function parseGithubUrl(raw: unknown): ParsedUrl {
  if (typeof raw !== 'string') return refuse('it is not a string');
  if (raw === '') return refuse('it is empty');
  if (raw.length > MAX_URL_LENGTH) return refuse(`it is longer than ${MAX_URL_LENGTH} characters`);
  if (!/^[\x21-\x7e]+$/.test(raw)) return refuse('it contains whitespace, a control character or a character that is not ASCII (percent-encode it)');
  if (raw.includes('\\')) return refuse('it contains a backslash');
  const m = /^https:\/\/github\.com(\/[^?#]*)?(?:[?#].*)?$/i.exec(raw);
  if (!m) return refuse('only https://github.com/<owner>/<repository> URLs are accepted, with no user name, port or other host');
  const segments = (m[1] ?? '').split('/').slice(1);
  if (segments.length > 0 && segments[segments.length - 1] === '') segments.pop();
  if (segments.length < 2) return refuse('the URL needs an owner and a repository, as in https://github.com/<owner>/<repository>');

  const decoded: string[] = [];
  for (const segment of segments) {
    let text: string;
    try {
      text = decodeURIComponent(segment);
    } catch {
      return refuse('it contains a malformed percent-encoding');
    }
    if (text === '' || text === '.' || text === '..') return refuse('it contains an empty, "." or ".." path segment');
    if (text.includes('/') || text.includes('\\') || HIDDEN.test(text)) return refuse('it contains a slash, backslash, control or invisible character inside a path segment');
    decoded.push(text);
  }
  const [owner, rawRepo, kind, ref, ...path] = decoded as [string, string, string?, string?, ...string[]];
  if (!OWNER.test(owner)) return refuse('the owner is not a valid GitHub user or organization name');
  const repo = rawRepo.endsWith('.git') ? rawRepo.slice(0, -4) : rawRepo;
  if (!REPO.test(repo) || repo === '.' || repo === '..') return refuse('the repository name is not valid');
  if (kind === undefined) return { ok: true, owner, repo, ref: undefined, path: [], canonical: `https://github.com/${owner}/${repo}` };
  if (kind !== 'tree') return refuse('only repository URLs and https://github.com/<owner>/<repository>/tree/<ref>/<folder> URLs are accepted (a file, issue or pull request URL is not)');
  if (ref === undefined) return refuse('a /tree/ URL needs a ref (a branch, tag or commit) after it');
  if (!REF.test(ref) || ref.includes('..')) return refuse('the ref is not a plain branch, tag or commit name (letters, digits, ".", "_" and "-"; a name with a slash cannot be used, give a tag or a commit)');
  if (path.length > MAX_PATH_SEGMENTS) return refuse(`the folder is nested more than ${MAX_PATH_SEGMENTS} levels deep`);
  let chars = 0;
  for (const segment of path) {
    if (Buffer.byteLength(segment) > 255) return refuse('a folder name is longer than 255 bytes');
    chars += segment.length + 1;
  }
  if (chars > MAX_PATH_CHARS) return refuse(`the folder path is longer than ${MAX_PATH_CHARS} characters`);
  const tail = path.map((s) => `/${encodeURIComponent(s)}`).join('');
  return { ok: true, owner, repo, ref, path, canonical: `https://github.com/${owner}/${repo}/tree/${ref}${tail}` };
}

/** What a caller's input looks like in a result: credentials in a URL masked, invisible characters shown, cut short. */
export function displayUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const masked = raw.replace(/^(\s*[A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#\s]*@/, '$1***@');
  return cleanThirdPartyText(masked.slice(0, 400), 200);
}

// --- Endpoints --------------------------------------------------------------------------------

export interface Endpoints {
  /** Where API requests go. */
  origin: string;
  /** The hosts (with a port when it is not the default) a request or a redirect may reach. */
  hosts: ReadonlySet<string>;
}

/** The only hosts this Actor talks to. */
export const PRODUCTION: Endpoints = { origin: 'https://api.github.com', hosts: new Set(['api.github.com', 'codeload.github.com']) };

export const TEST_GITHUB_ENV = 'SKILL_SCAN_TEST_GITHUB';

/**
 * A local stand-in for GitHub, for this repository's tests only: `http://127.0.0.1:<port>`, read
 * from SKILL_SCAN_TEST_GITHUB, and never when the Actor runs on Apify.
 */
export function testEndpoints(options: { isAtHome: boolean; env: Readonly<Record<string, string | undefined>> }): Endpoints | undefined {
  const value = options.env[TEST_GITHUB_ENV];
  if (options.isAtHome || value === undefined) return undefined;
  const m = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/.exec(value);
  if (!m || Number(m[1]) > 65535) return undefined;
  return { origin: value, hosts: new Set([`127.0.0.1:${m[1]}`]) };
}

// --- Requests ---------------------------------------------------------------------------------

export type GithubErrorCode = 'repo_not_found' | 'ref_not_found' | 'repo_unavailable' | 'github_rate_limited' | 'github_error' | 'too_large' | 'time_limit';

export class GithubError extends Error {
  readonly code: GithubErrorCode;
  /** The HTTP status that caused it, when there was one. */
  readonly status: number | undefined;
  constructor(code: GithubErrorCode, message: string, status?: number) {
    super(message);
    this.name = 'GithubError';
    this.code = code;
    this.status = status;
  }
}

export interface GithubClient {
  endpoints: Endpoints;
  fetch: typeof fetch;
  /** Epoch milliseconds after which nothing more is sent or read. */
  deadline: number;
  now: () => number;
  /** The publisher's read-only token (token.ts), if there is one. Sent only to the API origin. */
  token?: string | undefined;
}

const timeLimit = () => new GithubError('time_limit', 'The scan reached its time limit while waiting for GitHub, so nothing was charged.');

function allowed(client: GithubClient, url: URL): boolean {
  const origin = new URL(client.endpoints.origin);
  return url.protocol === origin.protocol && client.endpoints.hosts.has(url.host) && url.username === '' && url.password === '';
}

interface Answer {
  response: Response;
  signal: AbortSignal;
}

/** One GET, with redirects followed by hand and only to allowed hosts. */
async function get(client: GithubClient, first: URL, accept: string, identity = false): Promise<Answer> {
  let url = first;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!allowed(client, url)) throw new GithubError('github_error', 'GitHub sent the scan to a host this Actor does not connect to, so the request was refused.');
    const left = client.deadline - client.now();
    if (left <= 0) throw timeLimit();
    const signal = AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, left));
    let response: Response;
    try {
      response = await client.fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal,
        headers: { 'user-agent': USER_AGENT, accept, 'x-github-api-version': '2022-11-28', ...(identity ? { 'accept-encoding': 'identity' } : {}), ...(client.token !== undefined && url.origin === new URL(client.endpoints.origin).origin ? { authorization: `Bearer ${client.token}` } : {}) },
      });
    } catch (error) {
      if (signal.aborted) throw timeLimit();
      throw new GithubError('github_error', `GitHub could not be reached (${error instanceof Error ? (error.cause as { code?: string } | undefined)?.code ?? error.name : 'error'}), so nothing was charged. Try again later.`);
    }
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location) throw new GithubError('github_error', 'GitHub answered with a redirect that has no destination.');
      try {
        url = new URL(location, url);
      } catch {
        throw new GithubError('github_error', 'GitHub answered with a redirect to an address that could not be read.');
      }
      continue;
    }
    return { response, signal };
  }
  throw new GithubError('github_error', `GitHub redirected more than ${MAX_REDIRECTS} times.`);
}

/** Maps a failed status to a named error; undefined for a success. */
function statusError(response: Response, what: 'repo' | 'ref' | 'user'): GithubError | undefined {
  const status = response.status;
  if (status >= 200 && status < 300) return undefined;
  const remaining = response.headers.get('x-ratelimit-remaining');
  if (status === 429 || (status === 403 && (remaining === '0' || response.headers.get('retry-after') !== null))) {
    const reset = Number(response.headers.get('x-ratelimit-reset'));
    const when = Number.isFinite(reset) && reset > 0 ? ` GitHub says the limit resets at ${new Date(reset * 1000).toISOString()}.` : '';
    return new GithubError('github_rate_limited', `GitHub's request limit is used up, so this scan was not run and nothing was charged.${when} Try again later.`);
  }
  if (status === 404) {
    if (what === 'ref') return new GithubError('ref_not_found', 'That branch, tag or commit was not found in the repository, so nothing was charged.');
    return new GithubError('repo_not_found', 'The repository was not found or is not public, so nothing was charged. Only public repositories are scanned.');
  }
  if (status === 403 || status === 451) return new GithubError('repo_unavailable', `GitHub refused this request (status ${status}), so nothing was charged. The repository may be blocked or disabled, or GitHub may be limiting requests for a while: try again later.`, status);
  return new GithubError('github_error', `GitHub answered with status ${status}, so nothing was charged. Try again later.`, status);
}

/** The body as bytes, at most `max`, or the error the cap, the deadline or a broken connection gives. */
async function readBody(answer: Answer, max: number, tooLarge: () => GithubError): Promise<Buffer> {
  const { response, signal } = answer;
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > max) {
    await response.body?.cancel().catch(() => {});
    throw tooLarge();
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > max) {
        await reader.cancel().catch(() => {});
        throw tooLarge();
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof GithubError) throw error;
    if (signal.aborted) throw timeLimit();
    throw new GithubError('github_error', 'The connection to GitHub broke while reading its answer, so nothing was charged.');
  }
  return Buffer.concat(chunks);
}

async function getJson(client: GithubClient, path: string, what: 'repo' | 'ref' | 'user'): Promise<{ body: unknown; headers: Headers; status: number }> {
  const answer = await get(client, new URL(path, client.endpoints.origin), 'application/vnd.github+json');
  const failure = statusError(answer.response, what);
  if (failure) {
    await answer.response.body?.cancel().catch(() => {});
    throw failure;
  }
  const bytes = await readBody(answer, MAX_JSON_BYTES, () => new GithubError('github_error', 'GitHub sent an answer larger than this Actor reads, so nothing was charged.'));
  try {
    return { body: JSON.parse(bytes.toString('utf8')) as unknown, headers: answer.response.headers, status: answer.response.status };
  } catch {
    throw new GithubError('github_error', 'GitHub sent an answer that is not JSON, so nothing was charged.');
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const count = (v: unknown): number | undefined => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : undefined);
const isoDate = (v: unknown): string | undefined => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T[\d:.]{8,12}(?:Z|[+-]\d{2}:\d{2})$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : undefined);
const OWNER_TYPES = new Set(['User', 'Organization']);

export interface RepoMeta {
  fullName: string;
  defaultBranch: string | undefined;
  stars: number | undefined;
  forks: number | undefined;
  createdAt: string | undefined;
  pushedAt: string | undefined;
  ownerType: 'User' | 'Organization' | 'unknown';
  archived: boolean;
  fork: boolean;
}

/**
 * The public facts of a repository. A missing one is `repo_not_found` (GitHub's 404). So is any
 * repository GitHub flags `private: true`, or whose `visibility`, when it is given, is not "public".
 * That holds whatever the credential could read, so a publisher's token with more access than the
 * docs ask for still cannot get a private repository scanned (or charged for).
 */
export async function fetchRepo(client: GithubClient, owner: string, repo: string): Promise<RepoMeta> {
  const { body } = await getJson(client, `/repos/${owner}/${repo}`, 'repo');
  if (!isRecord(body)) throw new GithubError('github_error', 'GitHub sent an answer in a shape this Actor does not read, so nothing was charged.');
  if (body.private === true || (body.visibility !== undefined && body.visibility !== 'public')) {
    throw new GithubError('repo_not_found', 'The repository was not found or is not public, so nothing was charged. Only public repositories are scanned.');
  }
  const branch = typeof body.default_branch === 'string' && /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/.test(body.default_branch) && !body.default_branch.includes('..') && body.default_branch.length <= 200 ? body.default_branch : undefined;
  const type = isRecord(body.owner) && typeof body.owner.type === 'string' && OWNER_TYPES.has(body.owner.type) ? (body.owner.type as 'User' | 'Organization') : 'unknown';
  return {
    fullName: `${owner}/${repo}`,
    defaultBranch: branch,
    stars: count(body.stargazers_count),
    forks: count(body.forks_count),
    createdAt: isoDate(body.created_at),
    pushedAt: isoDate(body.pushed_at),
    ownerType: type,
    archived: body.archived === true,
    fork: body.fork === true,
  };
}

/** When the account that owns the repository was created. */
export async function fetchOwner(client: GithubClient, owner: string): Promise<{ createdAt: string | undefined; type: string | undefined }> {
  const { body } = await getJson(client, `/users/${owner}`, 'user');
  if (!isRecord(body)) throw new GithubError('github_error', 'GitHub sent an answer in a shape this Actor does not read, so nothing was charged.');
  return { createdAt: isoDate(body.created_at), type: typeof body.type === 'string' && OWNER_TYPES.has(body.type) ? body.type : undefined };
}

const MAX_COMMIT_PAGE = 100_000_000;
const commitDate = (body: unknown): string | undefined => {
  const first = Array.isArray(body) ? (body[0] as unknown) : undefined;
  const commit = isRecord(first) && isRecord(first.commit) ? first.commit : undefined;
  const author = commit && isRecord(commit.author) ? isoDate(commit.author.date) : undefined;
  return author ?? (commit && isRecord(commit.committer) ? isoDate(commit.committer.date) : undefined);
};

/**
 * The number of commits on `ref` (the default branch when absent) and the date of the first one.
 * With a page size of one, the page number of the "last" link is the count. Two requests.
 * An unknown ref is `ref_not_found`; an empty repository has no commits.
 */
export async function fetchCommitStats(client: GithubClient, owner: string, repo: string, ref: string | undefined): Promise<{ commits: number | undefined; firstCommit: string | undefined }> {
  const base = `/repos/${owner}/${repo}/commits?per_page=1${ref === undefined ? '' : `&sha=${encodeURIComponent(ref)}`}`;
  let first: Awaited<ReturnType<typeof getJson>>;
  try {
    first = await getJson(client, base, 'ref');
  } catch (error) {
    if (error instanceof GithubError && error.status === 409) return { commits: 0, firstCommit: undefined };
    if (error instanceof GithubError && error.status === 422 && ref !== undefined) throw new GithubError('ref_not_found', 'That branch, tag or commit was not found in the repository, so nothing was charged.');
    throw error;
  }
  const link = first.headers.get('link');
  const last = link ? /<[^>]*[?&]page=(\d+)[^>]*>;\s*rel="last"/.exec(link) : null;
  const page = last ? Number(last[1]) : undefined;
  if (page === undefined || !Number.isSafeInteger(page) || page < 1 || page > MAX_COMMIT_PAGE) {
    const only = Array.isArray(first.body) ? first.body.length : 0;
    return { commits: only, firstCommit: commitDate(first.body) };
  }
  if (page === 1) return { commits: 1, firstCommit: commitDate(first.body) };
  const lastPage = await getJson(client, `${base}&page=${page}`, 'ref');
  return { commits: page, firstCommit: commitDate(lastPage.body) };
}

/**
 * The repository's tarball: the API redirects to the download host, and the gzip bytes are read up
 * to `maxBytes` (a larger one is `too_large`, by its declared length at once or by counting).
 */
export async function downloadTarball(client: GithubClient, owner: string, repo: string, ref: string | undefined, maxBytes: number): Promise<Buffer> {
  const path = `/repos/${owner}/${repo}/tarball${ref === undefined ? '' : `/${encodeURIComponent(ref)}`}`;
  const answer = await get(client, new URL(path, client.endpoints.origin), 'application/vnd.github+json', true);
  const failure = statusError(answer.response, 'ref');
  if (failure) {
    await answer.response.body?.cancel().catch(() => {});
    throw failure;
  }
  return readBody(answer, maxBytes, () => new GithubError('too_large', `The repository's archive is larger than ${Math.floor(maxBytes / (1024 * 1024))} MiB, so it was not scanned and nothing was charged. Scan a smaller repository.`));
}

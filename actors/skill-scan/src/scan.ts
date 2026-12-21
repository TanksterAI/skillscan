// One scan, from a GitHub URL to a result: read the repository's public facts, download its
// archive, extract it with strict limits into a temporary directory, find the skill folders, run the skillscan
// engine over them, clean what the repository wrote, and fit the result into a size limit.
//
// Nothing here runs, installs or imports anything from the repository, and no host the caller named
// is ever contacted: the only hosts are GitHub's API and download hosts (see github.ts).
//
// An error is always a free answer: `{ status: 'error', error, message, charged: false }`.
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { ARCHIVE_LIMITS, ArchiveError, extractTarball, type ArchiveLimits } from './archive.ts';
import { SKILL_SCAN, type ToolAnswer } from './billing.ts';
import { runEngine, type EngineRunner } from './engine.ts';
import { GithubError, PRODUCTION, displayUrl, downloadTarball, fetchCommitStats, fetchOwner, fetchRepo, parseGithubUrl, type Endpoints, type GithubClient } from './github.ts';
import { MAX_SKILL_FOLDERS, findSkillFolders, resolveFolder } from './skills.ts';
import { SCANNED_TEXT_NOTE, cleanReport, cleanThirdPartyText } from './untrusted.ts';
import { DISCLAIMER } from '../../../src/report.mjs';

/** The whole scan, from the first request to the answer. */
export const SCAN_DEADLINE_MS = 90_000;
/**
 * How long after the deadline the outer watchdog answers for a scan that has not. The deadline is
 * checked by each step (requests, the scanner); this covers a step that ignores it. It cannot
 * interrupt synchronous work (the extraction), which the archive limits bound instead.
 */
export const WATCHDOG_GRACE_MS = 5_000;
/** The most the scanner itself may take. */
export const ENGINE_TIMEOUT_MS = 40_000;
/** The most a result may be, as JSON. */
export const MAX_RESULT_BYTES = 1024 * 1024;

export interface ScanEnv {
  endpoints?: Endpoints;
  fetch?: typeof fetch;
  now?: () => number;
  deadlineMs?: number;
  watchdogGraceMs?: number;
  engine?: EngineRunner;
  /** How a temporary directory is removed (tests time it). */
  removeDir?: (dir: string) => Promise<void>;
  /** A directory the scan may create its temporary directory in. */
  tmpRoot: string;
  limits?: ArchiveLimits;
  maxSkillFolders?: number;
  /** The publisher's read-only GitHub token (token.ts); sent to the API host only, never put in a result. */
  githubToken?: string | undefined;
}

type Obj = Record<string, any>;
type Counts = { high: number; medium: number; low: number; info: number };
const SEVERITIES = ['high', 'medium', 'low', 'info'] as const;
const RANK: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };

const fail = (url: unknown, error: string, message: string): ToolAnswer => ({
  isError: true,
  payload: { status: 'error', error, message, charged: false, url: displayUrl(url) },
});

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The text a caller reads first. It never says a skill is safe: it says what was found, and what that is not. */
export function summarise(input: { folders: number; files: number; counts: Counts; repo: string; symlinks: number; truncated: boolean }): string {
  const { counts } = input;
  const total = counts.high + counts.medium + counts.low + counts.info;
  const parts: string[] = [];
  parts.push(`Scanned ${plural(input.folders, 'skill folder', 'skill folders')} (${plural(input.files, 'file', 'files')}) in ${input.repo}.`);
  if (total === 0) parts.push('The scanner found nothing to report. That says nothing about whether the skill can be trusted: the scanner reads files for known patterns and misses anything it has no check for.');
  else {
    parts.push(`Findings: ${counts.high} high, ${counts.medium} medium, ${counts.low} low, ${counts.info} info.`);
    if (counts.high > 0) parts.push('Read the high findings first.');
  }
  if (input.symlinks > 0) parts.push(`${plural(input.symlinks, 'symbolic link was', 'symbolic links were')} not extracted and not scanned.`);
  if (input.truncated) parts.push('The result is over the size limit and shows only the first findings, most severe first.');
  parts.push('Advisory evidence, not a safety verdict.');
  return parts.join(' ');
}

/** Keeps a result under the size limit by dropping the least severe findings first, and says so. */
export function fitResult<T extends Obj>(payload: T, maxBytes: number = MAX_RESULT_BYTES): T {
  const size = (o: unknown) => Buffer.byteLength(JSON.stringify(o));
  if (size(payload) <= maxBytes) return payload;
  const skills: Obj[] = Array.isArray(payload.skills) ? payload.skills : [];
  const sorted = skills.map((s) => ({ ...s, report: { ...s.report, findings: [...(s.report?.findings ?? [])].sort((a: Obj, b: Obj) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)) } }));
  const totals = sorted.map((s) => s.report.findings.length as number);
  const most = Math.max(...totals, 0);
  const build = (limit: number): Obj => {
    const next = sorted.map((s, i) => {
      const findings = s.report.findings.slice(0, limit);
      const report: Obj = { ...s.report, findings };
      if (Array.isArray(report.skipped)) report.skipped = report.skipped.slice(0, limit === 0 ? 0 : 50);
      if (findings.length < totals[i]!) report.findingsTruncated = { shown: findings.length, total: totals[i] };
      return { ...s, report };
    });
    const text = typeof payload.summary?.text === 'string' ? `${payload.summary.text.replace(/ Advisory evidence, not a safety verdict\.$/, '')} The result is over the size limit and shows only the first findings, most severe first. Advisory evidence, not a safety verdict.` : undefined;
    return { ...payload, skills: next, truncated: true, summary: { ...payload.summary, ...(text ? { text } : {}) } };
  };
  // The full result did not fit. Find the most findings per skill that do: the size only grows with the
  // count, so a binary search over [0, most - 1] finds it. With none shown it is the smallest result there is.
  let out = build(0);
  let low = 1;
  let high = most - 1;
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const candidate = build(mid);
    if (size(candidate) <= maxBytes) {
      out = candidate;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return out as T;
}

const hexCommit = (top: string | undefined): string | undefined => {
  const last = top?.split('-').pop();
  return last && /^[0-9a-f]{7,40}$/.test(last) ? last : undefined;
};

const sumCounts = (reports: Obj[]): Counts => {
  const counts: Counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const r of reports) for (const k of SEVERITIES) counts[k] += Number(r.summary?.counts?.[k]) || 0;
  return counts;
};

/** What the watchdog needs of a scan in progress: how to stop it, and what it has put on disk. */
interface Running {
  signal: AbortSignal;
  base?: string | undefined;
}

/** `send`, with each request also aborted when the watchdog stops the scan. */
const stoppable = (send: typeof fetch, stop: AbortSignal): typeof fetch => (input, init) => send(input, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, stop]) : stop });

const removeDir = (dir: string) => rm(dir, { recursive: true, force: true }).catch(() => {});

/** Scans one public GitHub repository or folder. Never throws, and always answers: see WATCHDOG_GRACE_MS. */
export async function skillScan(rawUrl: unknown, env: ScanEnv): Promise<ToolAnswer> {
  const stop = new AbortController();
  const running: Running = { signal: stop.signal };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const watchdog = new Promise<ToolAnswer>((resolve) => {
    timer = setTimeout(() => {
      stop.abort();
      const answer = fail(rawUrl, 'time_limit', 'The scan reached its time limit and was stopped, so nothing was charged.');
      // A removal that hangs must not hold the answer back: it gets one more grace period.
      if (running.base !== undefined) setTimeout(() => resolve(answer), env.watchdogGraceMs ?? WATCHDOG_GRACE_MS);
      if (running.base === undefined) resolve(answer);
      else void (env.removeDir ?? removeDir)(running.base).then(() => resolve(answer));
    }, (env.deadlineMs ?? SCAN_DEADLINE_MS) + (env.watchdogGraceMs ?? WATCHDOG_GRACE_MS));
  });
  try {
    const answer = await Promise.race([scanOnce(rawUrl, env, running), watchdog]);
    // Once the watchdog has fired its answer is the only one, so nothing finished late is charged.
    return stop.signal.aborted ? await watchdog : answer;
  } finally {
    clearTimeout(timer);
  }
}

async function scanOnce(rawUrl: unknown, env: ScanEnv, running: Running): Promise<ToolAnswer> {
  const parsed = parseGithubUrl(rawUrl);
  if (!parsed.ok) return fail(rawUrl, parsed.error, parsed.message);

  const now = env.now ?? Date.now;
  const client: GithubClient = { endpoints: env.endpoints ?? PRODUCTION, fetch: stoppable(env.fetch ?? fetch, running.signal), deadline: now() + (env.deadlineMs ?? SCAN_DEADLINE_MS), now, token: env.githubToken };
  const limits = env.limits ?? ARCHIVE_LIMITS;
  const maxFolders = env.maxSkillFolders ?? MAX_SKILL_FOLDERS;
  const engine: EngineRunner = env.engine ?? ((dirs, options, timeoutMs) => runEngine(dirs, options, timeoutMs));
  const { owner, repo } = parsed;
  const folder = parsed.path.join('/');
  let base: string | undefined;
  try {
    const meta = await fetchRepo(client, owner, repo);
    const ref = parsed.ref;
    const facts = Promise.allSettled([fetchOwner(client, owner), fetchCommitStats(client, owner, repo, ref)]);
    // The facts never reject (allSettled), so a failed download cannot leave an unhandled rejection.
    const tarball = await downloadTarball(client, owner, repo, ref, limits.maxCompressedBytes);
    const [ownerResult, commitResult] = await facts;
    if (commitResult.status === 'rejected' && commitResult.reason instanceof GithubError && commitResult.reason.code === 'ref_not_found') throw commitResult.reason;
    const unavailable: string[] = [];
    const accountCreated = ownerResult.status === 'fulfilled' ? ownerResult.value.createdAt : undefined;
    const commits = commitResult.status === 'fulfilled' ? commitResult.value.commits : undefined;
    const firstCommit = commitResult.status === 'fulfilled' ? commitResult.value.firstCommit : undefined;
    if (accountCreated === undefined) unavailable.push('accountCreated');
    if (commits === undefined) unavailable.push('commits');
    if (firstCommit === undefined) unavailable.push('firstCommit');
    const ownerType = meta.ownerType !== 'unknown' ? meta.ownerType : ownerResult.status === 'fulfilled' && ownerResult.value.type ? ownerResult.value.type : 'unknown';

    // A scan the watchdog has answered for writes nothing more.
    if (running.signal.aborted) return fail(rawUrl, 'time_limit', 'The scan reached its time limit and was stopped, so nothing was charged.');
    base = await mkdtemp(join(env.tmpRoot, 'skill-scan-'));
    running.base = base;
    const extracted = await extractTarball(tarball, join(base, 'repo'), limits, running.signal);
    const root = resolveFolder(join(base, 'repo'), parsed.path);
    if (root === undefined) return fail(rawUrl, 'path_not_found', 'The folder in the URL is not in the repository at that ref, or it is a file. If the branch name has a slash in it, use a tag or a commit in the URL instead, because the first segment after /tree/ is read as the ref. Nothing was charged.');
    const found = findSkillFolders(root, { maxFolders });
    if (found.truncated || found.folders.length > maxFolders) return fail(rawUrl, 'too_many_skills', `This URL holds more than ${maxFolders} skill folders (or too many folders to search). Scan one skill at a time with a /tree/<ref>/<folder> URL. Nothing was charged.`);
    if (found.folders.length === 0) return fail(rawUrl, 'no_skill_found', 'No SKILL.md was found in the repository or folder, so there is nothing to scan. Nothing was charged.');

    const provenance: Obj = { repo: meta.fullName };
    for (const [k, v] of Object.entries({ accountCreated, stars: meta.stars, forks: meta.forks, commits, firstCommit })) if (v !== undefined) provenance[k] = v;
    const left = client.deadline - now();
    if (left <= 0) return fail(rawUrl, 'time_limit', 'The scan reached its time limit before the scanner ran, so nothing was charged.');
    const result = await engine(found.folders.map((f) => join(root, f)), { provenance, now: new Date(now()).toISOString() }, Math.min(ENGINE_TIMEOUT_MS, left));
    if (!result.ok) return result.error === 'time_limit' ? fail(rawUrl, 'time_limit', 'The scanner did not finish in time, so nothing was charged.') : fail(rawUrl, 'scan_incomplete', 'The scanner did not complete, so nothing was charged and no partial result is given.');

    const skills = found.folders.map((rel, i) => {
      const path = [folder, rel].filter(Boolean).join('/');
      const report = cleanReport({ ...result.reports[i]!, target: { name: path === '' ? repo : path.split('/').pop()!, path: [meta.fullName, path].filter(Boolean).join('/') } });
      return { path: cleanThirdPartyText(path, 300), report };
    });
    const reports = skills.map((s) => s.report as Obj);
    const counts = sumCounts(reports);
    const highest = SEVERITIES.find((k) => counts[k] > 0) ?? 'none';
    const filesScanned = reports.reduce((n, r) => n + (Number(r.summary?.filesScanned) || 0), 0);
    const symlinks = extracted.symlinks.map((l) => ({ path: cleanThirdPartyText(l.path, 300), target: cleanThirdPartyText(l.target, 300) }));
    const commit = hexCommit(extracted.topDirectory);
    const payload: Obj = {
      url: parsed.canonical,
      status: 'scanned',
      event: SKILL_SCAN,
      repo: { fullName: meta.fullName, ref: ref ?? meta.defaultBranch ?? 'HEAD', folder },
      provenance: { source: 'github-public-api', accountCreated, ownerType, repoCreated: meta.createdAt, pushedAt: meta.pushedAt, stars: meta.stars, forks: meta.forks, commits, firstCommit, archived: meta.archived, fork: meta.fork, unavailable },
      archive: { compressedBytes: tarball.length, expandedBytes: extracted.bytes, files: extracted.files, directories: extracted.directories, symlinkCount: extracted.symlinkCount, symlinksNotExtracted: symlinks, ...(commit ? { commit } : {}) },
      skills,
      summary: { skillFolders: skills.length, filesScanned, counts, highestSeverity: highest, text: summarise({ folders: skills.length, files: filesScanned, counts, repo: meta.fullName, symlinks: extracted.symlinkCount, truncated: false }) },
      dataNote: SCANNED_TEXT_NOTE,
      disclaimer: DISCLAIMER,
    };
    return { isError: false, payload: fitResult(payload) };
  } catch (error) {
    if (error instanceof GithubError || error instanceof ArchiveError) return fail(rawUrl, error.code, error.message);
    return fail(rawUrl, 'github_error', 'The scan could not be completed, so nothing was charged.');
  } finally {
    if (base !== undefined) await (env.removeDir ?? removeDir)(base);
  }
}

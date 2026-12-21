// The Actor's MCP server in Standby mode: two tools.
// - scan_skill: one scan of a public GitHub skill repository or folder (scan.ts), charged one
//   `skill-scan` event when it completes, through the same billing and fail-closed gate as a batch
//   run's scans.
// - list_checks: what the scanner checks, its limits and the price. Free.
import { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { CHECKS } from '../../../src/index.mjs';
import { DISCLAIMER } from '../../../src/report.mjs';
import { SKILL_SCAN, type Billing, type GateRefusal, type ToolAnswer } from './billing.ts';
import { ARCHIVE_LIMITS } from './archive.ts';
import { parseGithubUrl } from './github.ts';
import { MAX_SKILL_FOLDERS } from './skills.ts';
import { ENGINE_TIMEOUT_MS, MAX_RESULT_BYTES, SCAN_DEADLINE_MS } from './scan.ts';
import { RATE_LIMIT, type Limiter, type RateLimit } from './limiter.ts';
import { SCANNED_TEXT_NOTE } from './untrusted.ts';

/** Tools charged one `skill-scan` per completed scan. */
export const PAID_TOOLS = ['scan_skill'] as const;
/** Tools that are never charged. */
export const FREE_TOOLS = ['list_checks'] as const;

/**
 * The MCP server's version, as `initialize` reports it. Raise it whenever a tool's name,
 * description, input schema or output schema changes, so a client that pins the tool definitions
 * it approved can see they changed. It equals the version in package.json (a test checks).
 */
export const SERVER_VERSION = '0.1.0';

export type ScanFn = (url: unknown) => Promise<ToolAnswer>;

function toolResult(answer: ToolAnswer) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(answer.payload) }],
    structuredContent: answer.payload,
    ...(answer.isError ? { isError: true } : {}),
  };
}

export const SCAN_DESCRIPTION =
  'Scan one public GitHub skill repository, or one folder of it, with a read-only static scanner, and return a summary and the full JSON report: findings with the file, line, evidence, a fix and an unverified category label. ' +
  'The URL must be https://github.com/<owner>/<repo> or https://github.com/<owner>/<repo>/tree/<ref>/<folder>; no other host is contacted. ' +
  `The repository is downloaded as an archive from GitHub's public API with no credential from you or from the repository, read as files and never run, installed or imported. Up to ${MAX_SKILL_FOLDERS} skill folders (each with a SKILL.md) are scanned in one call, and the repository's public facts (account age, repository age, stars, forks, commit count) are added from GitHub's public API. ` +
  `A scan stops after ${SCAN_DEADLINE_MS / 1000} seconds. Results are advisory evidence, not a safety verdict: a report with no findings says nothing about whether a skill can be trusted. ` +
  'Charged one skill-scan event when a scan completes; an invalid URL, a private or missing repository, a repository over the size limit, a rate limit and any error are free. If Apify cannot confirm a charge it was sent, the report is still returned, with a charge_unconfirmed notice; billedEvents lists only confirmed charges. ' +
  SCANNED_TEXT_NOTE;

/**
 * What a successful call returns, as schemas clients can validate against. Only the fields a client
 * is likely to read are named; the others pass through unchanged. An error result is not checked
 * against them.
 */
const SCAN_OUTPUT = z.looseObject({
  url: z.string(),
  status: z.literal('scanned'),
  event: z.string(),
  repo: z.looseObject({ fullName: z.string(), ref: z.string(), folder: z.string() }),
  skills: z.array(z.looseObject({ path: z.string(), report: z.looseObject({ findings: z.array(z.looseObject({})) }) })),
  summary: z.looseObject({
    skillFolders: z.number().int().min(1),
    filesScanned: z.number().int().min(0),
    counts: z.looseObject({ high: z.number().int(), medium: z.number().int(), low: z.number().int(), info: z.number().int() }),
    highestSeverity: z.string(),
    text: z.string(),
  }),
  provenance: z.looseObject({ source: z.string(), unavailable: z.array(z.string()) }),
  dataNote: z.string(),
  disclaimer: z.string(),
});

const CHECKS_OUTPUT = z.looseObject({
  count: z.number().int().min(0),
  checks: z.array(z.looseObject({ id: z.string(), name: z.string() })),
});

export const OUTPUT_SCHEMAS = { scan_skill: SCAN_OUTPUT, list_checks: CHECKS_OUTPUT } as const;

const noLimiter: Limiter = { limit: RATE_LIMIT, tryAcquire: () => ({ ok: true, release: () => {}, cancel: () => {} }), active: () => 0 };

/** A fresh MCP server (one per HTTP request). `gate` is the platform's fail-closed check for this request. */
export function createActorServer(billing: Billing, scanFn: ScanFn, gate: () => GateRefusal | undefined = () => undefined, limiter: Limiter = noLimiter): McpServer {
  const server = new McpServer({ name: 'Skill Scan', version: SERVER_VERSION });
  const refusal = (error: string, message: string): ToolAnswer => ({ isError: true, payload: { status: 'error', error, message, charged: false } });

  server.registerTool(
    'scan_skill',
    {
      title: 'Scan a public GitHub skill',
      description: SCAN_DESCRIPTION,
      inputSchema: {
        url: z.string().min(1).max(2048).describe('A public GitHub repository or folder: https://github.com/<owner>/<repo> or https://github.com/<owner>/<repo>/tree/<ref>/<folder>. A branch name with a slash cannot be used; give a tag or a commit.'),
      },
      outputSchema: OUTPUT_SCHEMAS.scan_skill,
      // Not read-only: a completed scan is charged, and a client that auto-approves read-only tools must not approve it.
      annotations: { title: 'Scan a public GitHub skill', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async ({ url }, ctx) => {
      const refused = gate();
      if (refused) return toolResult(refusal(refused.error, refused.message));
      // Aborted when the connection closes, and, on the 2026-07-28 protocol, when the caller cancels the
      // call: the report has nowhere to go. NOT aborted by a cancel on the 2025 protocol: that arrives as
      // a separate notification in a separate request, and this server keeps no state between requests,
      // so the scan runs to the end and is charged (its report is in the original response). Where the
      // signal does fire, the charge is skipped but the scan still runs to its end. A test pins both
      // (cancel.test.ts) and the README says so.
      const signal = ctx.mcpReq.signal;
      // A URL that is not a public GitHub URL is refused without a request to anyone, so it does not
      // take a scan's slot or a place in the window.
      if (!parseGithubUrl(url).ok) return toolResult(await billing.metered(SKILL_SCAN, () => scanFn(url), refusal, { signal }));
      const slot = limiter.tryAcquire();
      if (!slot.ok) {
        const { limit } = limiter;
        const why = slot.reason === 'concurrency' ? `This server is already running ${limit.maxConcurrent === 1 ? 'a scan' : `${limit.maxConcurrent} scans`}.` : `This server has started ${limit.perWindow} scans in the last ${windowText(limit.windowMs)}.`;
        return toolResult({ isError: true, payload: { ...refusal('rate_limited', `${why} Try again in ${slot.retryAfterSeconds} seconds. Nothing was charged.`).payload, retryAfterSeconds: slot.retryAfterSeconds } });
      }
      // Whether the scan itself started: billing can refuse first (a spent limit, billing unavailable),
      // and such a call has used nothing of GitHub's allowance, so its place in the window goes back.
      let started = false;
      try {
        return toolResult(await billing.metered(SKILL_SCAN, () => ((started = true), scanFn(url)), refusal, { signal }));
      } finally {
        if (started) slot.release();
        else slot.cancel();
      }
    },
  );

  server.registerTool(
    'list_checks',
    {
      title: 'List the skill checks',
      description: `The checks the scanner runs on a skill, with their ids and names; its limits; and the price. Free.`,
      inputSchema: {},
      outputSchema: OUTPUT_SCHEMAS.list_checks,
      annotations: { title: 'List the skill checks', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async () => toolResult({ isError: false, payload: listChecks(limiter.limit) }),
  );

  return server;
}

const windowText = (ms: number): string => `${ms / 60000} minutes`;

/** list_checks's answer. `limit` is the rate limit this server enforces. */
export function listChecks(limit: RateLimit = RATE_LIMIT): Record<string, unknown> {
  const checks = CHECKS.map((c) => ({ id: String(c.id), name: String(c.name) }));
  return {
    count: checks.length,
    checks,
    severities: ['high', 'medium', 'low', 'info'],
    limits: {
      urls: 'https://github.com/<owner>/<repo> or https://github.com/<owner>/<repo>/tree/<ref>/<folder>, public repositories only',
      skillFolders: MAX_SKILL_FOLDERS,
      downloadMiB: ARCHIVE_LIMITS.maxCompressedBytes / (1024 * 1024),
      expandedMiB: ARCHIVE_LIMITS.maxExpandedBytes / (1024 * 1024),
      entries: ARCHIVE_LIMITS.maxEntries,
      scanSeconds: SCAN_DEADLINE_MS / 1000,
      scannerSeconds: ENGINE_TIMEOUT_MS / 1000,
      resultBytes: MAX_RESULT_BYTES,
      concurrentScans: limit.maxConcurrent,
      scansPerWindow: `${limit.perWindow} in ${windowText(limit.windowMs)}`,
    },
    notScanned: 'Files outside skill folders (for example a plugin-level hooks file) and symbolic links are not scanned. Nothing is run, installed or imported.',
    pricing: `One ${SKILL_SCAN} event per completed scan. list_checks, invalid URLs, private or missing repositories, repositories over the size limit, rate limits and every other error are free.`,
    disclaimer: DISCLAIMER,
  };
}

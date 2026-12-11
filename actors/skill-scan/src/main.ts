// Skill Scan on Apify: the skillscan engine's read-only checks against a public GitHub skill the
// user names, billed per completed scan (pay per event, `skill-scan`).
//
// Two ways in, as the SDK reports the run's origin (APIFY_META_ORIGIN):
// - Standby: an MCP server at /mcp with scan_skill (paid) and list_checks (free). Single-tenant:
//   each user's server runs in the user's own Apify account, so the user pays the run's platform
//   usage and a `skill-scan` event for each completed scan.
// - Anything else (the input form, the API, a schedule, the Store's daily test): a batch run that
//   scans the input's URLs, writes one dataset item per URL and exits.
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { Actor, log } from 'apify';
import { API_CLIENT_OPTIONS, SKILL_SCAN } from './billing.ts';
import { runBatch } from './batch.ts';
import { testEndpoints } from './github.ts';
import { MCP_PATH } from './http.ts';
import { skillScan, type ScanEnv } from './scan.ts';
import { describeToken, readGithubToken } from './token.ts';
import { createPlatform, createStandby } from './standby.ts';

// In Standby the SDK's API client is set to fail fast (see API_CLIENT_OPTIONS): a charge must never
// hang a tool call. A batch run keeps the client's defaults: it writes items of up to 4 MB, and its
// charge is made by pushData after the write.
const standbyRun = process.env.APIFY_META_ORIGIN === 'STANDBY';
const actor = standbyRun ? new Actor({ storageClientOptions: API_CLIENT_OPTIONS }) : new Actor();
await actor.init();
const warn = (message: string, data?: Record<string, unknown>) => log.warning(message, data);
// The test GitHub is honoured only off the platform (see testEndpoints), for this repository's tests.
const endpoints = testEndpoints({ isAtHome: actor.isAtHome(), env: process.env });
if (endpoints) warn(`Test mode: GitHub is ${endpoints.origin}. This is for the repository's tests only and is never on when the Actor runs on Apify.`);
// The optional read-only GitHub token, from the Actor's secret environment variable: it raises
// GitHub's request limit and is sent to api.github.com only. Only whether there is one is logged.
const github = readGithubToken(process.env);
if (github.problem) warn(github.problem);
log.info(`Scanning with ${describeToken(github.token)}.`);
const scanEnv: ScanEnv = { tmpRoot: tmpdir(), githubToken: github.token, ...(endpoints ? { endpoints } : {}) };

if (actor.config.get('metaOrigin') !== 'STANDBY') {
  const platform = createPlatform(actor, warn);
  const result = await runBatch(await actor.getInput(), {
    remaining: () => actor.getChargingManager().calculateMaxEventChargeCountWithinLimit(SKILL_SCAN),
    gate: () => platform.gate(undefined),
    scan: (url) => skillScan(url, scanEnv),
    push: async (item) => {
      await actor.pushData(item);
    },
    // The SDK writes the item within the run's limit, then charges the event (pushDataAndCharge).
    pushCharged: async (item, event) => {
      const { chargedCount, eventChargeLimitReached } = await actor.pushData(item, event);
      return { chargedCount, eventChargeLimitReached };
    },
    log: warn,
  });
  const failed = result.failedWrites > 0 ? ` ${result.failedWrites} item(s) could not be written (see the log).` : '';
  const summary = `${result.charged} scan(s) charged, ${result.uncharged} scan(s) not billed, ${result.free} free item(s).${failed} Results are in the dataset.`;
  // Fails only when nothing could be scanned as asked (invalid input, or pricing that refuses every
  // scan). A run that is not pay-per-event (the publisher testing) scans, with a warning.
  await actor.exit({ exitCode: result.ok ? 0 : 1, statusMessage: platform.alerted() ? `${summary} Pricing warning: see the log.` : summary });
} else {
  const standby = createStandby({ actor, log: warn, scanEnv });
  const server = createServer(standby.listener);
  const port = Number(actor.config.get('containerPort'));
  server.listen(port, () => {
    log.info('Skill Scan listening', { port, path: MCP_PATH, event: SKILL_SCAN });
  });

  let stopping = false;
  const shutdown = (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.info(`${signal}: stopping`);
    server.close();
    server.closeIdleConnections();
    // A run that raised a misconfiguration alert ends as failed; its status message says why.
    void actor.exit({ exitCode: standby.alerted() ? 1 : 0, statusMessage: standby.alerted() ? 'Stopped: misconfigured (see the earlier status message)' : 'Stopped' });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

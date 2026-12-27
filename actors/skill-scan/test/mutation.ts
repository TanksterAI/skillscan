// Mutation check on the billing and safety paths (the reference runner is the Tankster
// mcp-readiness Actor's): each mutant breaks one billing or safety rule in the source, and the unit
// and end-to-end tests must fail on it. Run with `npm run test:mutation`, by hand (CI does not run
// it: it takes a while). It rewrites a source file per mutant, runs the tests, and restores the file
// afterwards, on an error, on exit and on SIGINT, SIGTERM or SIGHUP (test/mutation-runner.test.ts).
// Exits 1 if any mutant survives.
import { spawn, type ChildProcess } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const ACTOR_DIR = fileURLToPath(new URL('..', import.meta.url));
const TESTS = ['test/archive.test.ts', 'test/github.test.ts', 'test/skills.test.ts', 'test/limiter.test.ts', 'test/untrusted.test.ts', 'test/engine.test.ts', 'test/scan.test.ts', 'test/billing.test.ts', 'test/batch.test.ts', 'test/tools.test.ts', 'test/standby.test.ts', 'test/http.test.ts', 'test/definition.test.ts', 'test/wording.test.ts', 'test/contract.test.ts', 'test/hostile.test.ts', 'test/safety.test.ts', 'test/token.test.ts', 'test/cancel.test.ts', 'test/private.test.ts', 'test/watchdog.test.ts', 'test/dependencies.test.ts', 'test/e2e.test.ts'];

interface Mutant {
  file: string;
  find: string;
  replace: string;
  breaks: string;
}

const MUTANTS: Mutant[] = [
  // Billing: reserve, charge on success, confirm, release; the platform gate (the reference's mutants).
  { file: 'src/billing.ts', find: 'if (!(available >= 1)) {', replace: 'if (!(available >= 0)) {', breaks: 'refuse only when the budget covers one event' },
  { file: 'src/billing.ts', find: '    if (Number.isNaN(available)) {', replace: '    if (false) {', breaks: 'an unreadable budget is billing_unavailable: no charge was sent' },
  { file: 'src/billing.ts', find: 'if (!(available >= 1)) {', replace: 'if (false) {', breaks: 'refuse at the spending limit' },
  { file: 'src/billing.ts', find: 'this.meter.remaining(event) - busy', replace: 'this.meter.remaining(event)', breaks: 'in-flight reservations count as spent' },
  { file: 'src/billing.ts', find: 'this.reserved.set(event, busy + 1);', replace: '', breaks: 'reserve before the work' },
  { file: 'src/billing.ts', find: 'if (answer.isError) return answer;', replace: '', breaks: 'never charge an error' },
  { file: 'src/billing.ts', find: '        charging = this.meter.charge(event);', replace: '        charging = Promise.resolve({ chargedCount: 1, eventChargeLimitReached: false });', breaks: 'charge a successful scan' },
  { file: 'src/billing.ts', find: '      const result = await this.confirm(event, charging);', replace: "      const result = { status: 'confirmed', chargedCount: 1 } as const; void this.confirm(event, charging);", breaks: 'the answer reports how the sent charge really ended' },
  { file: 'src/billing.ts', find: '      release();\n      const result', replace: '      const result', breaks: 'hand the reservation to the meter once the charge starts' },
  { file: 'src/billing.ts', find: '      if (released) return;\n', replace: '', breaks: 'release a reservation once' },
  { file: 'src/billing.ts', find: 'const left = this.inFlight(event) - 1;', replace: 'const left = this.inFlight(event);', breaks: 'release the reservation' },
  { file: 'src/billing.ts', find: 'if (left > 0) this.reserved.set(event, left);\n      else this.reserved.delete(event);', replace: 'this.reserved.delete(event);', breaks: 'release only this call\'s reservation' },
  { file: 'src/billing.ts', find: "      return { status: 'failed' };", replace: "      return { status: 'confirmed', chargedCount: 1 };", breaks: 'a charge that rejects after it was sent is reported unconfirmed' },
  { file: 'src/billing.ts', find: "if (outcome === 'timeout') {", replace: 'if (false) {', breaks: 'a charge not confirmed in 6 s is reported as such' },
  { file: 'src/billing.ts', find: 'busy > 0\n', replace: 'false\n', breaks: 'a refusal while another scan works says to retry' },
  { file: 'src/billing.ts', find: 'outcome.chargedCount < 1 && !this.unbilledLogged', replace: 'outcome.chargedCount < 0 && !this.unbilledLogged', breaks: 'an unbilled scan is logged' },
  { file: 'src/billing.ts', find: 'outcome.chargedCount < 1 && !this.unbilledLogged', replace: 'outcome.chargedCount < 1', breaks: 'an unbilled scan is logged once' },
  { file: 'src/billing.ts', find: 'remaining: (event) => actor.getChargingManager().calculateMaxEventChargeCountWithinLimit(event),', replace: 'remaining: () => Infinity,', breaks: 'the meter reads the SDK\'s budget' },
  { file: 'src/billing.ts', find: 'await actor.charge({ eventName: event, count: 1 });', replace: 'await actor.charge({ eventName: event, count: 2 });', breaks: 'one event per scan' },
  { file: 'src/billing.ts', find: 'export const API_CLIENT_OPTIONS = { maxRetries: 1,', replace: 'export const API_CLIENT_OPTIONS = { maxRetries: 8,', breaks: 'the API client gives up within the charge timeout' },
  { file: 'src/billing.ts', find: "        'spending_limit',", replace: "        'limit',", breaks: 'a refusal is named spending_limit' },
  { file: 'src/billing.ts', find: 'if (price === undefined) {', replace: 'if (false) {', breaks: 'a missing (misnamed) event is a pricing problem' },
  { file: 'src/billing.ts', find: 'if (!(price > 0)) return', replace: 'if (false) return', breaks: 'a $0 price is a pricing problem' },
  { file: 'src/billing.ts', find: 'if (itemPrice !== undefined && itemPrice !== 0) {', replace: 'if (false) {', breaks: 'a priced dataset-item event is a pricing problem (free items stay free)' },
  { file: 'src/billing.ts', find: "if (!info.isPayPerEvent) return 'This run is not pay-per-event", replace: "if (false) return 'This run is not pay-per-event", breaks: 'a run that is not pay-per-event is reported' },
  { file: 'src/billing.ts', find: 'if (pricing.isPayPerEvent) {', replace: 'if (false) {', breaks: 'misconfigured pricing refuses paid scans' },
  { file: 'src/billing.ts', find: 'callerUserId !== options.runUserId)', replace: 'false)', breaks: 'a caller from another account (multi-tenant) is refused' },
  { file: 'src/billing.ts', find: 'if (!options.isAtHome) return undefined;', replace: '', breaks: 'local runs are not gated' },
  { file: 'src/billing.ts', find: '    if (alerted.has(message)) return;\n', replace: '', breaks: 'one alert per problem' },
  { file: 'src/billing.ts', find: 'Check the run\'s charges in Apify Console to see what was billed. You already have this report, so there is no need to scan this server again to get it.', replace: 'It was not charged. Retry in a minute.', breaks: 'the notice never says not charged and never asks for a retry' },
  { file: 'src/billing.ts', find: '      const confirmed = result.status === \'confirmed\' && result.chargedCount >= 1;', replace: '      const confirmed = result.status === \'confirmed\';', breaks: 'a charge billed for fewer events than reserved is unconfirmed' },
  { file: 'src/billing.ts', find: '      const billed = result.status === \'confirmed\' ? result.chargedCount : 0;', replace: '      const billed = 1;', breaks: 'billedEvents lists only confirmed charges' },
  { file: 'src/billing.ts', find: '        payload.notice = CHARGE_UNCONFIRMED;\n', replace: '', breaks: 'an unconfirmed charge carries the charge_unconfirmed notice' },
  { file: 'src/billing.ts', find: '      if (!confirmed) {\n        const state', replace: "      if (!confirmed) return refuse('billing_unavailable', 'withheld');\n      if (!confirmed) {\n        const state", breaks: 'a report whose charge was sent is delivered, not withheld' },
  { file: 'src/billing.ts', find: "        return refuse('billing_unavailable', \"Apify's billing failed before this scan's charge could be sent", replace: "        throw error;\n        return refuse('billing_unavailable', \"Apify's billing failed before this scan's charge could be sent", breaks: 'a meter that throws before sending refuses the scan, uncharged' },
  // The scanned repository: URL rules, GitHub access, archive extraction, the scan, the tools and the wiring.
  { file: 'src/github.ts', find: 'const m = /^https:\\/\\/github\\.com(', replace: 'const m = /^https?:\\/\\/[^/]*(', breaks: 'only https://github.com URLs are accepted' },
  { file: 'src/github.ts', find: "  if (raw.includes('\\\\')) return refuse('it contains a backslash');\n", replace: '', breaks: 'a backslash in a URL is refused' },
  { file: 'src/github.ts', find: "if (text === '' || text === '.' || text === '..') return", replace: 'if (false) return', breaks: '. and .. segments are refused' },
  { file: 'src/github.ts', find: "if (kind !== 'tree') return refuse(", replace: 'if (false) return refuse(', breaks: 'only repository and /tree/ URLs are accepted' },
  { file: 'src/github.ts', find: "if (!REF.test(ref) || ref.includes('..')) return", replace: 'if (false) return', breaks: 'a ref is a plain name' },
  { file: 'src/github.ts', find: 'if (!OWNER.test(owner)) return', replace: 'if (false) return', breaks: 'the owner is a valid account name' },
  { file: 'src/github.ts', find: 'if (!allowed(client, url)) throw', replace: 'if (false) throw', breaks: 'a redirect to another host is refused' },
  { file: 'src/github.ts', find: "redirect: 'manual',", replace: "redirect: 'follow',", breaks: 'redirects are followed by hand' },
  { file: 'src/github.ts', find: "&& url.username === '' && url.password === ''", replace: '', breaks: 'a redirect with credentials in it is refused' },
  { file: 'src/github.ts', find: 'hop <= MAX_REDIRECTS', replace: 'hop <= 50', breaks: 'redirects are capped' },
  { file: 'src/github.ts', find: "headers: { 'user-agent': USER_AGENT, accept,", replace: "headers: { authorization: 'Bearer x', 'user-agent': USER_AGENT, accept,", breaks: 'no credential is sent to GitHub' },
  { file: 'src/github.ts', find: 'if (Number.isFinite(declared) && declared > max) {', replace: 'if (false) {', breaks: 'a declared size over the cap is refused at once' },
  { file: 'src/github.ts', find: '      if (total > max) {', replace: '      if (false) {', breaks: 'a body over the cap is cut while reading' },
  { file: 'src/github.ts', find: 'const signal = AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, left));', replace: 'const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS * 1000);', breaks: 'a request stops at the scan deadline' },
  { file: 'src/github.ts', find: 'if (left <= 0) throw timeLimit();', replace: '', breaks: 'no request is sent after the deadline' },
  { file: 'src/github.ts', find: 'if (options.isAtHome || value === undefined) return undefined;', replace: 'if (value === undefined) return undefined;', breaks: 'the test GitHub is never honoured on the platform' },
  { file: 'src/github.ts', find: 'const m = /^http:\\/\\/127\\.0\\.0\\.1:', replace: 'const m = /^http:\\/\\/[^:]*:', breaks: 'the test GitHub is loopback only' },
  { file: 'src/github.ts', find: "if (status === 429 || (status === 403 && (remaining === '0'", replace: "if (status === 429 || (status === 403 && (remaining === 'x'", breaks: 'a GitHub rate limit is named' },
  // Not mutated: the check that a resolved path stays inside the extraction directory (src/archive.ts) cannot be reached with a path the checks above it accept, because a "..", empty or absolute component is already refused. It is a second line of defence, and no input can show it working.
  { file: 'src/archive.ts', find: "part === '' || part === '.' || part === '..'", replace: "part === ''", breaks: 'a . or .. component is refused' },
  { file: 'src/archive.ts', find: "if (name.includes('\\\\')) throw unsafe(", replace: 'if (false) throw unsafe(', breaks: 'a backslash in a name is refused' },
  { file: 'src/archive.ts', find: 'if (!isDir && !isFile && !isLink) throw unsafe(', replace: 'if (false) throw unsafe(', breaks: 'hard links, devices and fifos are refused' },
  { file: 'src/archive.ts', find: 'if (isLink) {\n      summary.symlinkCount++;', replace: 'if (isLink && false) {\n      summary.symlinkCount++;', breaks: 'a symbolic link is listed, not created' },
  { file: 'src/archive.ts', find: "if (ancestor === 'file' || ancestor === 'link') throw", replace: "if (ancestor === 'file') throw", breaks: 'nothing is written below a link' },
  { file: 'src/archive.ts', find: "if (existing !== undefined && !(existing === 'dir' && isDir)) throw", replace: 'if (false) throw', breaks: 'a path named twice is refused' },
  { file: 'src/archive.ts', find: "{ flag: 'wx', mode: 0o644 }", replace: "{ flag: 'w', mode: 0o755 }", breaks: 'files are created, never overwritten, and never executable' },
  { file: 'src/archive.ts', find: 'if (++entries > limits.maxEntries) throw', replace: 'if (false) throw', breaks: 'the entry cap' },
  { file: 'src/archive.ts', find: 'if (summary.bytes > limits.maxExpandedBytes) throw', replace: 'if (false) throw', breaks: 'the expanded-size cap' },
  { file: 'src/archive.ts', find: 'if (rel.length > limits.maxDepth + 1) throw', replace: 'if (false) throw', breaks: 'the depth cap' },
  { file: 'src/archive.ts', find: "if (name === '' || CONTROL.test(name)) throw", replace: "if (name === '') throw", breaks: 'a control character in a name is refused' },
  { file: 'src/archive.ts', find: 'maxCompressedBytes: 20 * 1024 * 1024,', replace: 'maxCompressedBytes: 2000 * 1024 * 1024,', breaks: 'the download cap is 20 MiB' },
  { file: 'src/archive.ts', find: 'maxExpandedBytes: 32 * 1024 * 1024,', replace: 'maxExpandedBytes: 3200 * 1024 * 1024,', breaks: 'the expanded cap is 32 MiB (memory: what a scan may hold)' },
  { file: 'src/archive.ts', find: 'maxFileBytes: 16 * 1024 * 1024,', replace: 'maxFileBytes: 1600 * 1024 * 1024,', breaks: 'the file cap is 16 MiB' },
  { file: 'src/archive.ts', find: 'if (/^[A-Za-z]:/.test(parts[0]!)) throw', replace: 'if (false) throw', breaks: 'a drive-letter path is refused' },
  { file: 'src/scan.ts', find: 'if (base !== undefined) await (env.removeDir ?? removeDir)(base);', replace: '', breaks: 'the temporary directory is removed' },
  { file: 'src/scan.ts', find: 'const report = cleanReport({', replace: 'const report = ({', breaks: 'the report is cleaned' },
  { file: 'src/scan.ts', find: 'if (found.truncated || found.folders.length > maxFolders) return fail(', replace: 'if (false) return fail(', breaks: 'more than 10 skill folders is refused' },
  { file: 'src/scan.ts', find: 'if (found.folders.length === 0) return fail(', replace: 'if (false) return fail(', breaks: 'no skill is refused' },
  { file: 'src/scan.ts', find: 'if (root === undefined) return fail(', replace: 'if (false) return fail(', breaks: 'a missing folder is refused' },
  { file: 'src/scan.ts', find: 'if (size(payload) <= maxBytes) return payload;', replace: 'return payload;', breaks: 'a result stays under the size limit' },
  { file: 'src/scan.ts', find: '(RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)', replace: '(RANK[b.severity] ?? 9) - (RANK[a.severity] ?? 9)', breaks: 'the least severe findings are dropped first' },
  { file: 'src/scan.ts', find: "if (commitResult.status === 'rejected' && commitResult.reason instanceof GithubError && commitResult.reason.code === 'ref_not_found') throw commitResult.reason;", replace: '', breaks: 'an unknown ref is refused' },
  { file: 'src/scan.ts', find: "if (accountCreated === undefined) unavailable.push('accountCreated');", replace: '', breaks: 'facts GitHub would not give are listed' },
  { file: 'src/scan.ts', find: 'Math.min(ENGINE_TIMEOUT_MS, left)', replace: 'left + ENGINE_TIMEOUT_MS * 1000', breaks: 'the scanner has a time limit' },
  { file: 'src/scan.ts', find: 'export const SCAN_DEADLINE_MS = 90_000;', replace: 'export const SCAN_DEADLINE_MS = 9_000_000;', breaks: 'the scan deadline is 90 s' },
  { file: 'src/scan.ts', find: 'if (error instanceof GithubError || error instanceof ArchiveError) return fail(rawUrl, error.code, error.message);', replace: "return fail(rawUrl, 'github_error', 'x');", breaks: 'errors keep their code' },
  { file: 'src/scan.ts', find: "parts.push('Advisory evidence, not a safety verdict.');", replace: '', breaks: 'every summary says it is not a verdict' },
  { file: 'src/scan.ts', find: 'That says nothing about whether the skill can be trusted:', replace: 'That is a good sign:', breaks: 'no findings is not reported as good news' },
  { file: 'src/scan.ts', find: 'dataNote: SCANNED_TEXT_NOTE,', replace: '', breaks: 'the result carries the data note' },
  { file: 'src/scan.ts', find: '  if (!parsed.ok) return fail(rawUrl, parsed.error, parsed.message);', replace: '', breaks: 'an invalid URL is refused before any request' },
  { file: 'src/engine.ts', find: 'void worker.terminate();', replace: '', breaks: 'the scanner is stopped at its time limit' },
  { file: 'src/engine.ts', find: 'maxOldGenerationSizeMb: WORKER_MEMORY_MB', replace: 'maxOldGenerationSizeMb: 100000', breaks: 'the scanner has a memory limit' },
  { file: 'src/engine.ts', find: 'export const WORKER_MEMORY_MB = 192;', replace: 'export const WORKER_MEMORY_MB = 512;', breaks: 'the scanner thread\'s heap fits the smallest container with the download and its expansion' },
  { file: 'src/limiter.ts', find: 'if (active >= limit.maxConcurrent) return', replace: 'if (false) return', breaks: 'scans at once are capped' },
  { file: 'src/limiter.ts', find: 'if (starts.length >= limit.perWindow) return', replace: 'if (false) return', breaks: 'scan starts per window are capped' },
  { file: 'src/limiter.ts', find: '          if (released) return;\n', replace: '', breaks: 'a slot is released once' },
  { file: 'src/limiter.ts', find: 'export const RATE_LIMIT: RateLimit = { maxConcurrent: 1, perWindow: 10,', replace: 'export const RATE_LIMIT: RateLimit = { maxConcurrent: 2, perWindow: 10,', breaks: 'one scan at a time (two hostile scans must not share the container)' },
  { file: 'src/limiter.ts', find: 'export const RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 1,', replace: 'export const RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 4,', breaks: 'one scan at a time, with a token too' },
  { file: 'src/limiter.ts', find: 'perWindow: 10, windowMs: 60 * 60 * 1000 };', replace: 'perWindow: 100, windowMs: 60 * 60 * 1000 };', breaks: 'without a token, starts stay within what GitHub allows an address' },
  { file: 'src/limiter.ts', find: '(hasToken ? RATE_LIMIT_WITH_TOKEN : RATE_LIMIT)', replace: '(hasToken ? RATE_LIMIT_WITH_TOKEN : RATE_LIMIT_WITH_TOKEN)', breaks: 'without a token the lower limit applies' },
  { file: 'src/limiter.ts', find: '(hasToken ? RATE_LIMIT_WITH_TOKEN : RATE_LIMIT)', replace: '(hasToken ? RATE_LIMIT : RATE_LIMIT)', breaks: 'with a token the higher limit applies' },
  { file: 'src/limiter.ts', find: '  return {\n    limit,', replace: '  return {\n    limit: RATE_LIMIT,', breaks: 'a limiter says which limit it enforces' },
  { file: 'src/tools.ts', find: '        return toolResult(await billing.metered(SKILL_SCAN, () => ((started = true), scanFn(url)), refusal, { signal }));', replace: '        return toolResult(await ((started = true), scanFn(url)));', breaks: 'scan_skill is charged' },
  { file: 'src/tools.ts', find: '      if (refused) return toolResult(refusal(refused.error, refused.message));', replace: '', breaks: 'the platform gate runs before every paid scan' },
  { file: 'src/tools.ts', find: '        if (started) slot.release();', replace: '        if (false) slot.release();', breaks: 'a scan gives its slot back' },
  { file: 'src/tools.ts', find: '  SCANNED_TEXT_NOTE;', replace: "  '';", breaks: 'the description ends with the scanned text note' },
  { file: 'src/tools.ts', find: '      outputSchema: OUTPUT_SCHEMAS.scan_skill,\n', replace: '', breaks: 'scan_skill declares its output schema' },
  { file: 'src/tools.ts', find: "new McpServer({ name: 'Skill Scan', version: SERVER_VERSION })", replace: "new McpServer({ name: 'Skill Scan', version: '0.0.1' })", breaks: 'initialize reports the server version' },
  { file: 'src/tools.ts', find: '    async () => toolResult({ isError: false, payload: listChecks(limiter.limit) }),', replace: '    async () => toolResult(await billing.metered(SKILL_SCAN, () => ({ isError: false, payload: listChecks() }), refusal)),', breaks: 'list_checks is free' },
  { file: 'src/tools.ts', find: 'readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true', replace: 'readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true', breaks: 'scan_skill, which is charged, is not annotated read-only' },
  { file: 'src/tools.ts', find: 'if (!parseGithubUrl(url).ok) return', replace: 'if (false) return', breaks: 'an invalid URL does not take a scan slot or a place in the window' },
  { file: 'src/tools.ts', find: '        return toolResult(await billing.metered(SKILL_SCAN, () => ((started = true), scanFn(url)), refusal, { signal }));', replace: '        return toolResult(await billing.metered(SKILL_SCAN, () => ((started = true), scanFn(url)), refusal));', breaks: 'a caller that dropped the connection is not charged' },
  { file: 'src/tools.ts', find: 'async () => toolResult({ isError: false, payload: listChecks(limiter.limit) }),', replace: 'async () => toolResult({ isError: false, payload: listChecks() }),', breaks: 'list_checks states the limit the server enforces' },
  { file: 'src/tools.ts', find: 'refusal(\'rate_limited\'', replace: 'refusal(\'busy\'', breaks: 'a refused call is named rate_limited' },
  { file: 'src/standby.ts', find: 'rateLimitFor(options.scanEnv.githubToken !== undefined)', replace: 'rateLimitFor(true)', breaks: 'without a token the Standby server uses the lower limit' },
  { file: 'src/standby.ts', find: 'rateLimitFor(options.scanEnv.githubToken !== undefined)', replace: 'rateLimitFor(false)', breaks: 'with a token the Standby server uses the higher limit' },
  { file: 'src/billing.ts', find: 'if (options.signal?.aborted) return refuse(', replace: 'if (false) return refuse(', breaks: 'a caller that has gone is not charged' },
  { file: 'src/github.ts', find: 'client.token !== undefined && url.origin === new URL(client.endpoints.origin).origin ?', replace: 'client.token !== undefined ?', breaks: 'the GitHub token is sent to the API origin only, never to the download host' },
  { file: 'src/github.ts', find: 'client.token !== undefined && url.origin === new URL(client.endpoints.origin).origin ?', replace: 'url.origin === new URL(client.endpoints.origin).origin ?', breaks: 'no token, no Authorization header' },
  { file: 'src/github.ts', find: 'client.token !== undefined && url.origin === new URL(client.endpoints.origin).origin ?', replace: 'false ?', breaks: 'the GitHub token is sent to the API' },
  { file: 'src/scan.ts', find: 'deadline: now() + (env.deadlineMs ?? SCAN_DEADLINE_MS), now, token: env.githubToken };', replace: 'deadline: now() + (env.deadlineMs ?? SCAN_DEADLINE_MS), now };', breaks: 'a scan hands the GitHub token to its requests' },
  { file: 'src/token.ts', find: '{20,255}', replace: '{1,255}', breaks: 'a value that is not shaped like a token is ignored (too short)' },
  { file: 'src/token.ts', find: '[A-Za-z0-9_-]', replace: '[A-Za-z0-9_\\s-]', breaks: 'a value with whitespace or a line break is ignored' },
  { file: 'src/token.ts', find: 'const value = raw.trim();', replace: 'const value = raw;', breaks: 'a token is trimmed' },
  { file: 'src/token.ts', find: "if (value === '') return { problem: undefined };", replace: "if (value === '') return { problem: 'x' };", breaks: 'an empty variable is no token and no problem' },
  { file: 'src/token.ts', find: "(token === undefined ? 'no GitHub token' : 'a GitHub token')", replace: "(token === undefined ? 'no GitHub token' : `a GitHub token (${token})`)", breaks: 'only whether there is a token may be said, never any of it' },
  { file: 'src/main.ts', find: 'githubToken: github.token,', replace: '', breaks: 'the Actor scans with the token its secret variable holds' },
  { file: 'src/main.ts', find: 'if (github.problem) warn(github.problem);', replace: '', breaks: 'a variable that is not a token is reported, without its value' },
  { file: 'src/main.ts', find: 'log.info(`Scanning with ${describeToken(github.token)}.`);', replace: 'log.info(`Scanning with ${github.token}.`);', breaks: 'the token is never logged' },
  { file: 'src/github.ts', find: "GitHub's request limit is used up, so", replace: "GitHub's limit for unauthenticated requests is used up, so", breaks: 'the rate-limit message does not claim requests are unauthenticated' },
  { file: 'src/batch.ts', find: '      const outcome = await deps.pushCharged(answer.payload, SKILL_SCAN);', replace: '      await deps.push(answer.payload);\n      const outcome = { chargedCount: 1, eventChargeLimitReached: false };', breaks: 'a scanned item is written and charged by the SDK, in that order' },
  { file: 'src/batch.ts', find: '    if (!(deps.remaining() >= 1)) {', replace: '    if (false) {', breaks: 'at the spending limit the remaining URLs are not scanned' },
  { file: 'src/batch.ts', find: '      if (outcome.chargedCount > 0) result.charged++;\n      else result.uncharged++;', replace: '      result.charged++;', breaks: 'a scan the SDK did not bill is not counted as charged' },
  { file: 'src/batch.ts', find: '      await writeFree({ ...answer.payload, url: displayUrl(url), charged: false });', replace: '      await writeFree({ ...answer.payload, url: displayUrl(url), charged: true });', breaks: 'a free item says it was not charged' },
  { file: 'src/batch.ts', find: '    const refused = deps.gate();\n    if (refused) {', replace: '    const refused = deps.gate();\n    if (false) {', breaks: 'the pricing gate runs before every batch scan' },
  { file: 'src/batch.ts', find: '  if (urls.length > MAX_URLS) return', replace: '  if (false) return', breaks: 'at most 5 URLs per run' },
  { file: 'src/standby.ts', find: '  const billing = new Billing(apifyMeter(actor), log);', replace: '  const billing = new Billing({ remaining: () => Infinity, charge: async () => ({ chargedCount: 0, eventChargeLimitReached: false }) }, log);', breaks: 'the Actor bills through the Apify SDK' },
  { file: 'src/standby.ts', find: '    isAtHome: actor.isAtHome(),', replace: '    isAtHome: false,', breaks: 'the platform gate is on at home' },
  
  { file: 'src/main.ts', find: "if (actor.config.get('metaOrigin') !== 'STANDBY') {", replace: "if (actor.config.get('metaOrigin') === 'STANDBY') {", breaks: 'Standby runs serve MCP; other runs scan their input' },
  { file: 'src/main.ts', find: '  await actor.exit({ exitCode: result.ok ? 0 : 1,', replace: '  await actor.exit({ exitCode: 0,', breaks: 'a run with invalid input fails' },
  { file: 'src/main.ts', find: 'const endpoints = testEndpoints({ isAtHome: actor.isAtHome(), env: process.env });', replace: 'const endpoints = testEndpoints({ isAtHome: false, env: process.env });', breaks: 'the test GitHub is never honoured on the platform' },
  { file: 'src/untrusted.ts', find: 'return isInvisible(codePoint) ?', replace: 'return false ?', breaks: 'invisible characters are shown as escapes' },
  { file: 'src/untrusted.ts', find: 'if (length + width > limit) {', replace: 'if (false) {', breaks: 'each string is cut at its limit' },
  { file: 'src/untrusted.ts', find: 'const key = freeKey(to, cleanThirdPartyText(k, limit));', replace: 'const key = cleanThirdPartyText(k, limit);', breaks: 'keys that clean to the same text are all kept' },
  { file: 'src/untrusted.ts', find: 'Object.defineProperty(to, key, { value: copy(v), enumerable: true, writable: true, configurable: true });', replace: 'to[key] = copy(v);', breaks: 'a "__proto__" key stays an ordinary entry' },
  { file: 'src/untrusted.ts', find: 'if (Array.isArray(report.findings)) out.findings = report.findings.map(', replace: 'if (false) out.findings = report.findings.map(', breaks: 'file paths in findings are held to the path limit' },
  { file: 'src/untrusted.ts', find: '[0xe0000, 0xe007f], ', replace: '', breaks: 'Unicode tag characters are escaped' },
  { file: 'src/untrusted.ts', find: '[0x200b, 0x200f], [0x2028, 0x2029], [0x202a, 0x202e],', replace: '[0x200b, 0x200f], [0x202a, 0x202e],', breaks: 'bidirectional overrides are escaped' },
  { file: 'src/untrusted.ts', find: '[0x2028, 0x2029], ', replace: '', breaks: 'line and paragraph separators are escaped' },
  { file: 'src/untrusted.ts', find: '[0x0000, 0x0008], [0x000b, 0x000c], [0x000e, 0x001f], [0x007f, 0x009f], ', replace: '', breaks: 'control characters are escaped' },
  { file: 'src/untrusted.ts', find: 'export const SCANNED_LIMITS = {\n  /** A file path, a folder path or a target name. */\n  path: 300,', replace: 'export const SCANNED_LIMITS = {\n  /** A file path, a folder path or a target name. */\n  path: 30000,', breaks: 'file paths are cut at 300 characters' },
  // Private repositories, the shared token's budget, and the install from the lockfile.
  { file: 'src/github.ts', find: "if (body.private === true || (body.visibility", replace: "if ((body.visibility", breaks: 'a repository GitHub flags as private is refused' },
  { file: 'src/github.ts', find: "(body.visibility !== undefined && body.visibility !== 'public')", replace: 'false', breaks: 'a visibility other than public is refused' },
  { file: 'src/github.ts', find: "body.visibility !== undefined && body.visibility !== 'public'", replace: "body.visibility === 'private'", breaks: 'an internal visibility is refused too' },
  { file: 'src/limiter.ts', find: 'RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 1, perWindow: 60,', replace: 'RATE_LIMIT_WITH_TOKEN: RateLimit = { maxConcurrent: 1, perWindow: 600,', breaks: 'one run takes only a small part of the shared token (ten busy runs fit in its hour)' },
  { file: 'Dockerfile', find: 'RUN npm ci --prefix actors/skill-scan --omit=dev --ignore-scripts', replace: 'RUN npm ci --prefix actors/skill-scan --omit=dev', breaks: 'install scripts stay off in the image' },
  { file: 'Dockerfile', find: 'RUN npm ci --prefix actors/skill-scan --omit=dev --ignore-scripts', replace: 'RUN npm ci --prefix actors/skill-scan --ignore-scripts', breaks: 'dev dependencies stay out of the image' },
  // A result over the size limit keeps the most findings that fit.
  { file: 'src/scan.ts', find: '    if (size(candidate) <= maxBytes) {', replace: '    if (false) {', breaks: 'a result over the size limit keeps the findings that fit' },
  { file: 'src/scan.ts', find: '  let high = most - 1;', replace: '  let high = 0;', breaks: 'the search covers every count up to the most findings a skill has' },
  { file: 'src/scan.ts', find: '      low = mid + 1;', replace: '      low = high + 1;', breaks: 'a count that fits is not the answer until a larger one has been tried' },
  // The outer watchdog, and the window place of a call billing refused.
  { file: 'src/scan.ts', find: 'const answer = await Promise.race([scanOnce(rawUrl, env, running), watchdog]);', replace: 'const answer = await scanOnce(rawUrl, env, running);', breaks: 'a scan that never answers is answered for' },
  { file: 'src/scan.ts', find: 'return stop.signal.aborted ? await watchdog : answer;', replace: 'return answer;', breaks: 'nothing finished after the watchdog fired is charged' },
  { file: 'src/archive.ts', find: '  stop?.throwIfAborted();', replace: '', breaks: 'a stopped scan writes nothing' },
  { file: 'src/tools.ts', find: '        else slot.cancel();', replace: '        else slot.release();', breaks: 'a call billing refused gives its place in the window back' },
];

/** The Actor to mutate: this one, or a copy (test/mutation-runner.test.ts). */
const ROOT = process.env.MUTATION_ACTOR_DIR ?? ACTOR_DIR;
/** Run only the mutant with this 1-based number. */
const ONLY = process.env.MUTATION_ONLY ? Number(process.env.MUTATION_ONLY) : undefined;
/** Run only mutants FROM to TO (1-based, inclusive), e.g. MUTATION_RANGE=1-30, so several runners can share the work. */
const RANGE = /^(\d+)-(\d+)$/.exec(process.env.MUTATION_RANGE ?? '');

/** The file a mutant has changed, until it is put back: restored on every way out of the process. */
let applied: { path: string; original: string } | null = null;
let child: ChildProcess | null = null;

function restore(): void {
  if (applied === null) return;
  writeFileSync(applied.path, applied.original);
  applied = null;
}

process.on('exit', restore);
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
  process.on(signal, () => {
    if (child?.pid) try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ }
    restore();
    console.error(`${signal}: stopped; the mutated file was restored.`);
    process.exit(signal === 'SIGINT' ? 130 : 143);
  });
}

/**
 * The tests, in a child process group the signal handlers can stop (spawnSync would block them until
 * it ended). The dot reporter prints `X` for a failed test: the first one ends the run, since a
 * mutant that fails one test is caught. A run that never fails is a survivor.
 */
function runTests(): Promise<boolean> {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, ['--test', '--test-reporter=dot', '--test-timeout=120000', ...TESTS], { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'], detached: true });
    child = c;
    let settled = false;
    const stop = (passed: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        process.kill(-c.pid!, 'SIGKILL');
      } catch {
        // already gone
      }
      child = null;
      resolve(passed);
    };
    const timer = setTimeout(() => stop(false), 300_000);
    c.stdout!.on('data', (d: Buffer) => {
      if (d.includes('X')) stop(false);
    });
    c.once('exit', (code) => stop(code === 0));
  });
}

if (process.env.MUTATION_DRY === '1') {
  // Only check that every mutant's text is found exactly once; run nothing.
  let bad = 0;
  for (const [i, mutant] of MUTANTS.entries()) {
    const count = readFileSync(join(ROOT, mutant.file), 'utf8').split(mutant.find).length - 1;
    if (count !== 1) {
      console.error(`mutant ${i + 1}: expected one match in ${mutant.file}, found ${count}: ${mutant.find.slice(0, 80)}`);
      bad++;
    }
  }
  console.log(`${MUTANTS.length} mutants, ${bad} without exactly one match.`);
  process.exit(bad === 0 ? 0 : 1);
}

if (process.env.MUTATION_SKIP_BASELINE !== '1') {
  console.log('Baseline (no mutant): the tests must pass.');
  if (!(await runTests())) {
    console.error('The tests fail without any mutant: fix them first.');
    process.exit(1);
  }
}

const survivors: Mutant[] = [];
let ran = 0;
for (const [i, mutant] of MUTANTS.entries()) {
  if (ONLY !== undefined && ONLY !== i + 1) continue;
  if (RANGE && (i + 1 < Number(RANGE[1]) || i + 1 > Number(RANGE[2]))) continue;
  const path = join(ROOT, mutant.file);
  const original = readFileSync(path, 'utf8');
  const count = original.split(mutant.find).length - 1;
  if (count !== 1) {
    console.error(`mutant ${i + 1}: expected one match in ${mutant.file}, found ${count}: ${mutant.find}`);
    process.exit(1);
  }
  applied = { path, original };
  writeFileSync(path, original.replace(mutant.find, mutant.replace));
  console.log(`applied mutant ${i + 1}`);
  let caught: boolean;
  try {
    caught = !(await runTests());
  } finally {
    restore();
  }
  ran++;
  console.log(`${caught ? 'caught  ' : 'SURVIVED'} ${String(i + 1).padStart(2)} ${mutant.file}: ${mutant.breaks}`);
  if (!caught) survivors.push(mutant);
}

console.log(`\n${ran - survivors.length} of ${ran} mutants caught.`);
if (survivors.length > 0) process.exit(1);

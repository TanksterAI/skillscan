// The Actor definition (.actor/), checked against Apify's own published JSON schemas
// (@apify/json_schemas, @apify/input_schema) and against the code: Standby on, MCP at the path the
// server uses, the Docker build seeing the engine, the image carrying every module the Actor
// imports, the input's limits matching the code's, the event name and price, and a README whose
// numbers are the code's constants.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2019 } from 'ajv/dist/2019.js';
import { getActorSchemaValidator, getDatasetSchemaValidator, getOutputSchemaValidator } from '@apify/json_schemas';
import { validateInputSchema } from '@apify/input_schema';
import { CHECKS } from '../../../src/index.mjs';
import { ARCHIVE_LIMITS } from '../src/archive.ts';
import { MAX_URLS } from '../src/batch.ts';
import { SKILL_SCAN } from '../src/billing.ts';
import { parseGithubUrl } from '../src/github.ts';
import { MCP_PATH } from '../src/http.ts';
import { WORKER_MEMORY_MB } from '../src/engine.ts';
import { RATE_LIMIT, RATE_LIMIT_WITH_TOKEN } from '../src/limiter.ts';
import { ENGINE_TIMEOUT_MS, MAX_RESULT_BYTES, SCAN_DEADLINE_MS } from '../src/scan.ts';
import { MAX_SKILL_FOLDERS } from '../src/skills.ts';
import { FREE_TOOLS, PAID_TOOLS } from '../src/tools.ts';
import { SCANNED_LIMITS, SCANNED_TEXT_NOTE } from '../src/untrusted.ts';

const ACTOR_DIR = fileURLToPath(new URL('..', import.meta.url));
const DOT_ACTOR = join(ACTOR_DIR, '.actor');
const REPO_ROOT = resolve(ACTOR_DIR, '..', '..');
const json = (path: string) => JSON.parse(readFileSync(path, 'utf8'));
const actor = json(join(DOT_ACTOR, 'actor.json'));
const fromDotActor = (p: string) => resolve(DOT_ACTOR, p);
const readme = readFileSync(fromDotActor(actor.readme), 'utf8');
const input = json(fromDotActor(actor.input));
const MiB = 1024 * 1024;

/** The proposed price. Rishi approves it before it is set in Apify Console. */
const PRICE_USD = 0.03;
const PREFILL = 'https://github.com/anthropics/skills/tree/main/skills/brand-guidelines';

test("actor.json is valid against Apify's actor.json schema", () => {
  const validate = getActorSchemaValidator();
  assert.equal(validate(actor), true, JSON.stringify(validate.errors));
});

test("actor.json: Standby on, MCP at the server's path, files that exist, Store-length texts", () => {
  assert.equal(actor.actorSpecification, 1);
  assert.equal(actor.name, 'skill-scan');
  assert.equal(actor.usesStandbyMode, true);
  assert.equal(actor.webServerMcpPath, MCP_PATH);
  assert.match(actor.version, /^\d+\.\d+$/);
  for (const key of ['dockerfile', 'input', 'output', 'readme']) assert.ok(existsSync(fromDotActor(actor[key])), `${key}: ${actor[key]}`);
  assert.ok(existsSync(fromDotActor(actor.storages.dataset)), 'the dataset schema');
  assert.ok(actor.title.length <= 60);
  assert.ok(actor.description.length >= 50 && actor.description.length <= 300, `a Store-length description (${actor.description.length})`);
  assert.match(actor.description, /not a safety verdict/);
});

test('the Docker context is the repository root, so the image can take the engine', () => {
  assert.equal(fromDotActor(actor.dockerContextDir), REPO_ROOT);
  assert.ok(existsSync(join(REPO_ROOT, 'src', 'index.mjs')));
  assert.match(readFileSync(join(REPO_ROOT, '.dockerignore'), 'utf8'), /^\*\*\/node_modules$/m, 'local installs stay out of the context');
});

test('a scan ends well inside the platform request timeout, and the engine inside the scan', () => {
  assert.equal(SCAN_DEADLINE_MS, 90_000);
  assert.ok(ENGINE_TIMEOUT_MS < SCAN_DEADLINE_MS);
  assert.ok(SCAN_DEADLINE_MS + 6000 < 5 * 60_000, 'a scan and its charge end inside a 5-minute request timeout');
});

test('memory: what scans may hold at once fits the smallest container, with room for the process', () => {
  assert.equal(actor.defaultMemoryMbytes, 1024);
  assert.ok(actor.minMemoryMbytes <= actor.defaultMemoryMbytes && actor.defaultMemoryMbytes <= actor.maxMemoryMbytes);
  assert.ok(actor.minMemoryMbytes >= 1024, 'a hostile scan was measured at about 465 MB of the process; 512 MB would leave no margin');
  // One scan holds the download, its expansion (the gunzip may overshoot the cap by 8 MiB before it is
  // refused) and the scanner thread's heap. A hostile repository is the input, so assume every cap is
  // reached, and that the process itself (Node, the Apify SDK, the MCP server) takes 200 MB.
  const perScan = (ARCHIVE_LIMITS.maxCompressedBytes + ARCHIVE_LIMITS.maxExpandedBytes + 8 * MiB) / MiB + WORKER_MEMORY_MB;
  for (const limit of [RATE_LIMIT, RATE_LIMIT_WITH_TOKEN]) {
    assert.equal(limit.maxConcurrent, 1, 'two hostile scans must never share the container');
    assert.ok(limit.maxConcurrent * perScan + 200 <= actor.minMemoryMbytes, `${limit.maxConcurrent} x ${perScan} MB and 200 MB for the process fit ${actor.minMemoryMbytes} MB`);
  }
});

test('dependencies: the direct ones are pinned exactly; the install follows the lockfile when there is one, and the gap is stated when there is not', () => {
  const manifest = json(join(ACTOR_DIR, 'package.json'));
  for (const [name, version] of Object.entries({ ...manifest.dependencies, ...manifest.devDependencies })) assert.match(String(version), /^\d+\.\d+\.\d+$/, `${name} is pinned exactly`);
  const dockerfile = readFileSync(join(ACTOR_DIR, 'Dockerfile'), 'utf8');
  const setup = readFileSync(join(ACTOR_DIR, 'SETUP.md'), 'utf8');
  const copied = [...dockerfile.matchAll(/^COPY (?:--chown=\S+ )?(.+) (\S+)$/gm)].flatMap((m) => m[1]!.split(/\s+/));
  const lockPath = join(ACTOR_DIR, 'package-lock.json');
  if (existsSync(lockPath)) {
    // The state the follow-up leaves: a lockfile for the production tree, from the registry, in step with package.json.
    const lock = json(lockPath);
    assert.equal(lock.lockfileVersion, 3);
    assert.equal(lock.name, manifest.name);
    assert.deepEqual(lock.packages[''].dependencies, manifest.dependencies, 'the lockfile records the same runtime dependencies');
    assert.deepEqual(lock.packages[''].devDependencies, manifest.devDependencies, '`npm ci` refuses a lockfile that lacks what package.json lists');
    for (const [path, entry] of Object.entries(lock.packages as Record<string, { version?: string; resolved?: string; integrity?: string }>)) {
      if (path === '') continue;
      assert.match(String(entry.resolved), /^https:\/\/registry\.npmjs\.org\//, `${path} comes from the npm registry`);
      assert.match(String(entry.integrity), /^sha512-/, `${path} has an integrity hash`);
    }
    assert.match(dockerfile, /^RUN npm ci --prefix actors\/skill-scan --omit=dev --ignore-scripts /m, 'dependencies come from the lockfile, with no lifecycle scripts');
    assert.doesNotMatch(dockerfile, /^RUN .*(?:npm install|--no-package-lock)/m, 'nothing is resolved at build time');
    assert.ok(copied.includes('actors/skill-scan/package-lock.json'), 'the lockfile is copied before npm ci');
  } else {
    // The state of this branch: no lockfile, said so in the Dockerfile and in SETUP.md, and nothing claims otherwise.
    assert.match(dockerfile, /^RUN npm install --prefix actors\/skill-scan --omit=dev --ignore-scripts /m, 'the image installs the production tree, with no lifecycle scripts');
    assert.doesNotMatch(dockerfile, /^RUN .*npm ci/m, '`npm ci` needs a lockfile');
    assert.ok(!copied.includes('actors/skill-scan/package-lock.json'), 'a lockfile that is not there is not copied');
    assert.match(dockerfile, /no\s+(?:#\s*)?package-lock\.json is committed yet/, 'the Dockerfile says there is no lockfile');
    assert.match(setup, /Known gap: no `package-lock\.json` is committed yet/, 'SETUP.md says so');
    assert.doesNotMatch(setup, /installed with `npm ci`/, 'and does not claim a locked install');
    assert.ok(!/lockfile/i.test(readFileSync(join(DOT_ACTOR, 'README.md'), 'utf8')), 'the Store page makes no claim about one');
  }
});

test('SETUP.md tells the publisher what to change in Apify Console, and keeps the price proposed', () => {
  const setup = readFileSync(join(ACTOR_DIR, 'SETUP.md'), 'utf8');
  assert.match(setup, /Remove `apify-default-dataset-item`/);
  assert.match(setup, /only the event\s+\*\*`skill-scan`\*\*/);
  assert.match(setup, new RegExp(`proposed price is\\s+\\*\\*\\$${PRICE_USD.toFixed(2).replace('.', '\\.')}\\*\\*`));
  assert.match(setup, /stays proposed until the publisher approves it/);
  assert.match(setup, /`GITHUB_TOKEN`/);
  assert.match(setup, /tick "Secret"/);
  assert.match(setup, /Public repositories \(read-only\)/);
  assert.match(setup, /pay per event/i);
  assert.ok(setup.includes(`${RATE_LIMIT.perWindow} scans an hour`) && setup.includes(`${RATE_LIMIT_WITH_TOKEN.perWindow} scans in ${RATE_LIMIT_WITH_TOKEN.windowMs / 60000} minutes`), 'the limits it states are the code\'s');
  assert.ok(!/GITHUB_TOKEN[=:]\s*\S*(ghp_|github_pat_)/.test(setup), 'no token in the file');
});

test("the input schema is valid, and its limits are the code's", () => {
  validateInputSchema(new Ajv2019({ strict: false }), structuredClone(input));
  assert.deepEqual(input.required, ['urls']);
  const { urls } = input.properties;
  assert.equal(urls.maxItems, MAX_URLS);
  assert.equal(urls.minItems, 1);
  assert.equal(urls.uniqueItems, true);
  assert.equal(urls.editor, 'stringList');
  assert.deepEqual(Object.keys(input.properties), ['urls'], 'no host, no token, no option');
  assert.match(urls.description, new RegExp(`Up to ${MAX_URLS} public GitHub URLs`));
  assert.match(urls.description, new RegExp(`more than ${MAX_SKILL_FOLDERS} skill folders`));
  assert.match(input.description, /not a safety verdict/);
});

test('the prefilled input is one URL the URL rules accept', () => {
  const { urls } = input.properties;
  assert.deepEqual(urls.prefill, [PREFILL]);
  assert.equal(parseGithubUrl(PREFILL).ok, true);
  assert.equal(urls.default, undefined, 'a prefill, not a default: an API run must name its own URLs');
  const pattern = new RegExp(urls.items.pattern);
  assert.ok(pattern.test(PREFILL));
  assert.ok(!pattern.test('https://evil.example/a/b') && !pattern.test('http://github.com/a/b'));
});

test('the output and dataset schemas are valid, and the overview shows the fields items carry', () => {
  const output = json(fromDotActor(actor.output));
  const validateOutput = getOutputSchemaValidator();
  assert.equal(validateOutput(output), true, JSON.stringify(validateOutput.errors));
  assert.equal(output.properties.results.template, '{{links.apiDefaultDatasetUrl}}/items?view=overview');
  const dataset = json(fromDotActor(actor.storages.dataset));
  const validateDataset = getDatasetSchemaValidator();
  assert.equal(validateDataset(dataset), true, JSON.stringify(validateDataset.errors));
  assert.equal(dataset.fields, undefined, 'no field validation: error items differ from scanned ones');
  const view = dataset.views.overview;
  assert.deepEqual(Object.keys(view.display.properties), view.transformation.fields);
  assert.ok(view.transformation.fields.includes('url') && view.transformation.fields.includes('error'));
});

test('pay_per_event.json records the pricing: the event name the code charges, and the proposed price', () => {
  const events = json(join(DOT_ACTOR, 'pay_per_event.json'));
  assert.deepEqual(Object.keys(events), [SKILL_SCAN]);
  const event = events[SKILL_SCAN];
  assert.equal(event.eventPriceUsd, PRICE_USD);
  assert.ok(event.eventTitle && event.eventDescription);
  assert.match(event.eventDescription, /list_checks/, 'says what is free');
  assert.match(event.eventDescription, /private or missing repositories/);
  assert.equal(events['apify-default-dataset-item'], undefined, 'free items stay free');
});

/** Every local module main.ts loads, followed through static imports (relative specifiers only). */
function importGraph(entry: string): string[] {
  const seen = new Set<string>();
  const visit = (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(/(?:^|\n)\s*(?:import|export)\b[^;]*?\bfrom\s+'(\.[^']+)'/g)) visit(resolve(dirname(file), match[1]!));
  };
  visit(entry);
  return [...seen].map((f) => relative(REPO_ROOT, f)).sort();
}

test("the Dockerfile: Apify's Node image at Node 26, and every module the Actor imports", () => {
  const dockerfile = readFileSync(fromDotActor(actor.dockerfile), 'utf8');
  const manifest = json(join(ACTOR_DIR, 'package.json'));
  assert.equal(manifest.engines.node, '>=26');
  assert.match(dockerfile, /^FROM apify\/actor-node:26-slim@sha256:[0-9a-f]{64}$/m, 'the base image is pinned by tag and by digest');
  assert.match(dockerfile, /^USER myuser$/m);
  assert.match(dockerfile, /^CMD \["node", "actors\/skill-scan\/src\/main\.ts"\]$/m);
  const graph = [...new Set([...importGraph(join(ACTOR_DIR, 'src', 'main.ts')), ...importGraph(join(ACTOR_DIR, 'src', 'check-build.ts')), ...importGraph(join(ACTOR_DIR, 'src', 'engine-worker.ts'))])];
  assert.ok(graph.includes('src/index.mjs') && graph.includes('src/report.mjs') && graph.includes('actors/skill-scan/src/engine-worker.ts'), graph.join(', '));
  const copied = [...dockerfile.matchAll(/^COPY (?:--chown=\S+ )?(.+) (\S+)$/gm)].flatMap((m) => m[1]!.split(/\s+/));
  for (const file of [...graph, 'actors/skill-scan/.actor/input_schema.json']) {
    const covered = copied.some((c) => c === file || (c.endsWith('/') && file.startsWith(c)) || file.startsWith(`${c}/`));
    assert.ok(covered, `${file} is copied into the image`);
  }
  assert.ok(copied.includes('package.json'), 'the root package.json is copied');
  assert.equal(json(join(REPO_ROOT, 'package.json')).type, 'module');
  assert.deepEqual(json(join(REPO_ROOT, 'package.json')).dependencies, {}, 'the engine has no runtime dependencies to install');
  for (const [name, version] of Object.entries({ ...manifest.dependencies, ...manifest.devDependencies })) assert.match(String(version), /^\d+\.\d+\.\d+$/, `${name} is pinned exactly`);
  assert.match(dockerfile, /^RUN node actors\/skill-scan\/src\/check-build\.ts$/m);
});

test('the README says what the Actor does, what it costs and what it will not do', () => {
  assert.ok(readme.split(/\s+/).length >= 300);
  for (const tool of [...PAID_TOOLS, ...FREE_TOOLS]) assert.ok(readme.includes(`\`${tool}\``), tool);
  assert.match(readme, new RegExp(`\\$${PRICE_USD.toFixed(2).replace('.', '\\.')}\\b`));
  assert.ok(readme.includes(`\`${SKILL_SCAN}\``));
  assert.ok(readme.includes(`.apify.actor${MCP_PATH}`));
  assert.match(readme, /single-tenant/);
  for (const heading of ['## Pricing', '## FAQ', '## Limits', '## What it checks', '## How to run a batch scan', '## How to connect your agent']) assert.ok(readme.includes(heading), heading);
  assert.ok(readme.includes(PREFILL));
  assert.ok(readme.includes(SCANNED_TEXT_NOTE), 'the data note, word for word');
  assert.match(readme, /Nothing is run, installed or imported/);
  assert.match(readme, /Only GitHub's own hosts are contacted:\*\* `api\.github\.com` and `codeload\.github\.com`/);
  assert.match(readme, /No credentials from you or from a repository/);
  assert.match(readme, /optional GitHub token that has no repository permissions/);
  assert.doesNotMatch(readme, /daily test/i);
});

test("the README's numbers are the code's constants", () => {
  assert.ok(readme.includes(`runs ${CHECKS.length} checks`));
  for (const c of CHECKS) assert.ok(readme.includes(`| \`${c.id}\` |`), c.id);
  assert.ok(readme.includes(`A download over ${ARCHIVE_LIMITS.maxCompressedBytes / MiB} MiB, an archive that expands past ${ARCHIVE_LIMITS.maxExpandedBytes / MiB} MiB, more than ${ARCHIVE_LIMITS.maxEntries.toLocaleString('en-US')} entries, a file over ${ARCHIVE_LIMITS.maxFileBytes / MiB} MiB or a path nested deeper than ${ARCHIVE_LIMITS.maxDepth} levels is refused, free`));
  assert.ok(readme.includes(`A scan stops after ${SCAN_DEADLINE_MS / 1000} seconds, and the scanner itself after ${ENGINE_TIMEOUT_MS / 1000}`));
  assert.ok(readme.includes(`runs one scan at a time and starts at most ${RATE_LIMIT.perWindow} scans in ${RATE_LIMIT.windowMs / 60000} minutes`));
  assert.equal(RATE_LIMIT.maxConcurrent, 1);
  assert.ok(readme.includes(`(${RATE_LIMIT_WITH_TOKEN.perWindow} scans in ${RATE_LIMIT_WITH_TOKEN.windowMs / 60000} minutes when the publisher has set a GitHub token)`));
  assert.ok(readme.includes(`the Standby server starts at most ${RATE_LIMIT.perWindow} an hour`));
  assert.ok(readme.includes(`1 to ${MAX_URLS} public GitHub`));
  assert.ok(readme.includes(`more than ${MAX_SKILL_FOLDERS} skill folders`));
  assert.ok(readme.includes(`At most ${MAX_URLS} URLs per batch run and ${MAX_SKILL_FOLDERS} skill folders per scan`));
  assert.ok(readme.includes(`A result is at most ${MAX_RESULT_BYTES / MiB} MiB`));
  assert.ok(readme.includes(`File paths are cut at ${SCANNED_LIMITS.path} characters and every other string at ${SCANNED_LIMITS.text}`));
  assert.ok(readme.includes(`${actor.defaultMemoryMbytes} MB of memory by default`));
  assert.ok(readme.includes(`The download (the whole repository, even for a folder URL) is at most ${ARCHIVE_LIMITS.maxCompressedBytes / MiB} MiB`));
});

test('the README states the billing behaviour the code has', () => {
  assert.match(readme, /A batch run writes the item first, then charges it/);
  assert.match(readme, /The Standby server waits for Apify to confirm the charge before it answers/);
  for (const word of ['charge_unconfirmed', 'billing_unavailable', 'pricing_misconfigured', 'tenancy_misconfigured', 'spending_limit', 'rate_limited', 'time_limit']) assert.ok(readme.includes(`\`${word}\``), word);
  assert.match(readme, /per run, not per user/);
  assert.match(readme, /Save as a new task/);
  assert.doesNotMatch(readme, /report is withheld/);
});

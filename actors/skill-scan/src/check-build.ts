// Run once while the Docker image is built: loads every module the Actor uses, checks the URL rules
// and the prefilled input, and runs one real scan of a small skill over a local stand-in for
// GitHub, with no network. A broken image fails its build instead of a user's run. Exits non-zero
// on any failure.
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { CHECKS } from '../../../src/index.mjs';
import { Billing, UNMETERED } from './billing.ts';
import { parseGithubUrl } from './github.ts';
import { skillScan } from './scan.ts';
import { createActorServer, listChecks } from './tools.ts';

const fail = (message: string, detail?: unknown): never => {
  console.error(`check-build: ${message}`, detail ?? '');
  process.exit(1);
};

await import('apify');
if (CHECKS.length !== listChecks().count) fail('list_checks and the engine disagree');

const schema = JSON.parse(readFileSync(new URL('../.actor/input_schema.json', import.meta.url), 'utf8')) as { properties: { urls: { prefill: string[] } } };
for (const url of schema.properties.urls.prefill) if (!parseGithubUrl(url).ok) fail(`the prefilled URL ${url} is refused by the URL rules`);
for (const bad of ['http://github.com/a/b', 'https://github.com@evil.example/a/b', 'https://evil.example/a/b', 'https://api.github.com/repos/a/b']) if (parseGithubUrl(bad).ok) fail(`a URL that must be refused is accepted: ${bad}`);
new Billing(UNMETERED, () => {});
createActorServer(new Billing(UNMETERED, () => {}), async () => ({ isError: true, payload: {} }));

// One small tarball (a single file in a wrapping directory), built by hand: a tar header and block.
function tarball(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const header = Buffer.alloc(512);
    header.write(name, 0, 100);
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write('0', 156);
    header.write('ustar\0', 257);
    header.write('00', 263);
    let sum = 0;
    for (const byte of header) sum += byte;
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

const body = tarball({ 'owner-repo-1a2b3c4/SKILL.md': '---\nname: demo\ndescription: A demo skill.\n---\n# Demo\n' });
const json = (res: ServerResponse, value: unknown) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(value));
const server = createServer((req, res) => {
  const path = (req.url ?? '').split('?')[0]!;
  if (path === '/repos/owner/repo') return json(res, { default_branch: 'main', stargazers_count: 1, forks_count: 0, created_at: '2020-01-01T00:00:00Z', pushed_at: '2020-01-02T00:00:00Z', owner: { type: 'User' } });
  if (path === '/users/owner') return json(res, { created_at: '2019-01-01T00:00:00Z', type: 'User' });
  if (path === '/repos/owner/repo/commits') return json(res, [{ commit: { author: { date: '2020-01-01T00:00:00Z' } } }]);
  if (path === '/repos/owner/repo/tarball') return void res.writeHead(200, { 'content-type': 'application/gzip' }).end(body);
  res.writeHead(404).end();
});
await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address() as AddressInfo;
const tmp = mkdtempSync(join(tmpdir(), 'skill-scan-build-'));
try {
  const origin = `http://127.0.0.1:${port}`;
  const answer = await skillScan('https://github.com/owner/repo', { tmpRoot: tmp, endpoints: { origin, hosts: new Set([`127.0.0.1:${port}`]) } });
  const item = answer.payload as { status?: string; skills?: Array<{ report?: { tool?: { name?: string } } }> };
  if (answer.isError || item.status !== 'scanned' || item.skills?.length !== 1 || item.skills[0]?.report?.tool?.name !== 'skillscan') fail('the self-scan did not produce a report', answer.payload);
  console.log(`check-build: OK (${CHECKS.length} checks; one skill scanned over a local stand-in for GitHub)`);
} finally {
  server.close();
  server.closeAllConnections();
  rmSync(tmp, { recursive: true, force: true });
}

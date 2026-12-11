// Unit tests for the Actor's HTTP server (the reference's, the Tankster mcp-readiness Actor, with this Actor's tools): Apify's readiness probe, the MCP endpoint at /mcp (as a
// Standby request arrives: through Apify's proxy, with the Standby hostname as Host), the body cap,
// and nothing else served.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { Billing } from '../src/billing.ts';
import { createActorServer } from '../src/tools.ts';
import { createRequestListener, MAX_REQUEST_BODY_BYTES, MCP_PATH, READINESS_PROBE_HEADER } from '../src/http.ts';
import { SCANNED, recordingMeter } from './helpers.ts';

const meter = recordingMeter();
const billing = new Billing(meter, () => {});
const scan = async () => SCANNED;
const server: Server = createServer(createRequestListener(() => createActorServer(billing, scan)));
await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = (server.address() as AddressInfo).port;
after(() => new Promise<void>((resolve) => server.close(() => resolve())));

interface Raw {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** A raw HTTP request, so the test controls every header (Host included), as Apify's proxy sends it. */
function raw(method: string, path: string, headers: Record<string, string> = {}, body?: string): Promise<Raw> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const STANDBY_HOST = 'rishitank--mcp-server-skill-scanner.apify.actor';
const initialize = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raw', version: '1' } },
});

test('the readiness probe gets 200 at once, without touching MCP', async () => {
  const probe = await raw('GET', '/', { [READINESS_PROBE_HEADER]: '1' });
  assert.equal(probe.status, 200);
  assert.equal(probe.body, 'ok');
  assert.equal(READINESS_PROBE_HEADER, 'x-apify-container-server-readiness-probe', 'the header docs.apify.com names');
});

test('a plain GET / says where the MCP endpoint is', async () => {
  const home = await raw('GET', '/');
  assert.equal(home.status, 200);
  assert.match(home.body, /\/mcp/);
});

test('MCP is served at /mcp with the Standby hostname as Host (no localhost-only Host check)', async () => {
  const response = await raw(
    'POST',
    MCP_PATH,
    { host: STANDBY_HOST, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-apify-user-id': 'u1' },
    initialize,
  );
  assert.equal(response.status, 200, response.body);
  assert.match(response.body, /"serverInfo"/);
  assert.match(response.body, /Skill Scan/);
  assert.equal(MCP_PATH, '/mcp');
});

test('a query string on /mcp is still the MCP endpoint', async () => {
  const response = await raw('POST', `${MCP_PATH}?token=ignored`, { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, initialize);
  assert.equal(response.status, 200);
});

test('anything else is 404', async () => {
  for (const path of ['/mcp/extra', '/MCP', '/favicon.ico', '/readiness/mcp']) {
    const response = await raw('POST', path, { 'content-type': 'application/json' }, initialize);
    assert.equal(response.status, 404, path);
  }
});

test('a body over the cap is refused with 413 before it is parsed', async () => {
  const big = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: { pad: 'x'.repeat(MAX_REQUEST_BODY_BYTES) } });
  const response = await raw('POST', MCP_PATH, { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, big);
  assert.equal(response.status, 413);
  // Positive control: the largest URL the scan tool takes, JSON-escaped at its worst (a control
  // character is six bytes escaped), is not refused for its size.
  const worst = JSON.stringify({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'scan_skill', arguments: { url: String.fromCharCode(1).repeat(2048), profile: 'minimal', budget: 10, confirm_ownership: false, include_markdown: false } },
  });
  assert.ok(worst.length > 2048 * 6, `the worst case is ${worst.length} bytes`);
  const fits = await raw('POST', MCP_PATH, { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' }, worst);
  assert.notEqual(fits.status, 413, fits.body.slice(0, 200));
  assert.equal(fits.status, 200, fits.body.slice(0, 200));
});

test('a real MCP client over HTTP: list tools, call one, close', async () => {
  const client = new Client({ name: 'http-test', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}${MCP_PATH}`)));
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ['list_checks', 'scan_skill']);
  const before = meter.charges.length;
  const result = await client.callTool({ name: 'scan_skill', arguments: { url: 'https://github.com/acme/widgets' } });
  assert.notEqual(result.isError, true);
  assert.equal(meter.charges.length, before + 1, 'charged once');
  await client.close();
});

test('a server that fails to build answers 500 and the listener keeps serving', async () => {
  const errors: string[] = [];
  const failing = createServer(
    createRequestListener(
      () => {
        throw new Error('factory failed');
      },
      (e) => errors.push(e.message),
    ),
  );
  await new Promise<void>((resolve) => failing.listen(0, '127.0.0.1', resolve));
  const failingPort = (failing.address() as AddressInfo).port;
  try {
    const post = () =>
      new Promise<number>((resolve, reject) => {
        const req = httpRequest(
          { host: '127.0.0.1', port: failingPort, method: 'POST', path: MCP_PATH, headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' } },
          (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode ?? 0));
          },
        );
        req.on('error', reject);
        req.end(initialize);
      });
    assert.ok((await post()) >= 500, 'a server error, not a hang or a crash');
    assert.ok((await post()) >= 500, 'and the next request is still answered');
    assert.ok(errors.length > 0, 'the failure is reported');
  } finally {
    await new Promise<void>((resolve) => failing.close(() => resolve()));
  }
});

test('the caller\'s Apify user ID (X-Apify-User-ID) reaches the server factory, for the tenancy check', async () => {
  const seen: Array<string | undefined> = [];
  const probe = createServer(createRequestListener((caller) => (seen.push(caller), createActorServer(billing, scan))));
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const probePort = (probe.address() as AddressInfo).port;
  try {
    for (const headers of [{ 'x-apify-user-id': 'u-42' }, {}]) {
      await new Promise<void>((resolve, reject) => {
        const req = httpRequest(
          { host: '127.0.0.1', port: probePort, method: 'POST', path: MCP_PATH, headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers } },
          (res) => (res.resume(), res.on('end', () => resolve())),
        );
        req.on('error', reject);
        req.end(initialize);
      });
    }
    assert.deepEqual(seen, ['u-42', undefined]);
  } finally {
    await new Promise<void>((resolve) => probe.close(() => resolve()));
  }
});

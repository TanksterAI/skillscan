// The Actor's HTTP server, as Apify Standby needs it (docs.apify.com, "Develop Server Actors"), taken
// from the Tankster mcp-readiness Actor (src/http.ts):
//
// - Before a run serves requests, the platform sends GET / with the
//   `x-apify-container-server-readiness-probe` header and waits for any response: answered at once.
// - MCP is served at /mcp (`webServerMcpPath` in .actor/actor.json), over Streamable HTTP, for both
//   protocol eras (2025 stateless, and 2026-07-28), by the MCP SDK's own handler.
// - Everything else is 404.
//
// No Host or Origin check: the container has no address a browser can reach, every request comes
// through Apify's proxy (which requires the user's Apify API token), and its Host is the Standby
// hostname, which a localhost-only check would refuse.
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, type McpRequestContext, type McpServer } from '@modelcontextprotocol/server';

export const MCP_PATH = '/mcp';
export const READINESS_PROBE_HEADER = 'x-apify-container-server-readiness-probe';

/**
 * Largest request body read, in bytes. The biggest legitimate request is a scan_skill call with
 * a 2,048-character URL; JSON escapes a control character as six bytes, so the worst case is about
 * 12 KiB plus the envelope. 64 KiB leaves room and keeps a hostile body from being buffered.
 */
export const MAX_REQUEST_BODY_BYTES = 64 * 1024;

/** The header Apify's proxy adds to every authenticated request: the calling Apify user's ID. */
export const APIFY_USER_HEADER = 'x-apify-user-id';

/** `factory` builds one MCP server per request, given the caller's Apify user ID when present. */
export function createRequestListener(
  factory: (callerUserId: string | undefined) => McpServer,
  onerror: (error: Error) => void = (e) => console.error('MCP error', e.message),
): RequestListener {
  const perRequest = (ctx: McpRequestContext) => factory(ctx.requestInfo?.headers.get(APIFY_USER_HEADER) ?? undefined);
  const mcp = toNodeHandler(createMcpHandler(perRequest, { maxRequestBodySize: MAX_REQUEST_BODY_BYTES, onerror }), {
    maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
    onerror,
  });

  return (req: IncomingMessage, res: ServerResponse) => {
    const path = (req.url ?? '/').split('?')[0];
    if (path === '/' && req.headers[READINESS_PROBE_HEADER] !== undefined) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end('ok');
      return;
    }
    if (path === '/' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end('Skill Scan (Tankster AI). Connect an MCP client to /mcp.');
      return;
    }
    if (path === MCP_PATH) {
      // The adapter answers 500 itself when the handler throws; this only keeps a failure while
      // writing the response from becoming an unhandled rejection that would end the run.
      mcp(req, res).catch((error: unknown) => onerror(error instanceof Error ? error : new Error(String(error))));
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('Not found');
  };
}

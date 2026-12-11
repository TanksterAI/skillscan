// TEST ONLY. Drives an MCP server the way a real client does, in process: the real MCP client over
// the real HTTP handler (createMcpHandler), with a fetch that never leaves the process.
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler, type McpServer } from '@modelcontextprotocol/server';
import { SKILL_SCAN, type Meter, type ChargeOutcome, type ToolAnswer } from '../src/billing.ts';

/** The two eras a client may speak: the 2025 handshake, or the 2026-07-28 per-request envelope. */
export const ERAS = [{ mode: 'legacy' }, { mode: { pin: '2026-07-28' } }] as const;
export type Era = (typeof ERAS)[number];

/** Protocol versions the client sent, per connected client (to prove which era was spoken). */
export const versionsSeen = new WeakMap<Client, string[]>();

export async function connect(factory: () => McpServer, era: Era = ERAS[0]): Promise<Client> {
  const handler = createMcpHandler(factory);
  const seen: string[] = [];
  const transport = new StreamableHTTPClientTransport(new URL('http://actor.test/mcp'), {
    fetch: async (input, init) => {
      const request = new Request(input as string | URL | Request, init as RequestInit);
      seen.push(request.headers.get('mcp-protocol-version') ?? 'none');
      return handler.fetch(request);
    },
  });
  const client = new Client({ name: 'test', version: '1.0.0' }, { versionNegotiation: era } as never);
  await client.connect(transport);
  versionsSeen.set(client, seen);
  return client;
}

/** A tools/call's structured payload and whether it is an error. */
export async function call(client: Client, name: string, args: Record<string, unknown> = {}) {
  const result = (await client.callTool({ name, arguments: args })) as { isError?: boolean; structuredContent?: Record<string, any>; content?: Array<{ text?: string }> };
  let payload: Record<string, any> = result.structuredContent ?? {};
  if (!result.structuredContent) {
    const text = result.content?.[0]?.text ?? '';
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { text };
    }
  }
  return { isError: result.isError === true, payload };
}

/** A meter with a budget of `limit` events that records every charge. */
export function recordingMeter(limit = Infinity): Meter & { charges: string[] } {
  const charges: string[] = [];
  return {
    charges,
    remaining: () => limit - charges.length,
    async charge(event): Promise<ChargeOutcome> {
      charges.push(event);
      return { chargedCount: 1, eventChargeLimitReached: limit - charges.length <= 0 };
    },
  };
}

/** A scan answer that satisfies the tool's output schema. */
export const SCANNED: ToolAnswer = {
  isError: false,
  payload: {
    url: 'https://github.com/acme/widgets',
    status: 'scanned',
    event: SKILL_SCAN,
    repo: { fullName: 'acme/widgets', ref: 'main', folder: '' },
    skills: [{ path: '', report: { findings: [] } }],
    summary: { skillFolders: 1, filesScanned: 1, counts: { high: 0, medium: 0, low: 0, info: 0 }, highestSeverity: 'none', text: 'Advisory evidence, not a safety verdict.' },
    provenance: { source: 'github-public-api', unavailable: [] },
    dataNote: 'data',
    disclaimer: 'd',
  },
};

// TEST ONLY. A local stand-in for the parts of GitHub's public API the Actor reads: repository
// metadata, an account, the commit list (with its Link header), and the tarball (a redirect from the
// API host to the download host, here the same server). It records every request, so a test can
// prove what was sent (no credentials) and what was never asked for.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Endpoints } from '../src/github.ts';

export interface FakeRepo {
  owner: string;
  name: string;
  defaultBranch?: string;
  stars?: number;
  forks?: number;
  createdAt?: string;
  pushedAt?: string;
  ownerType?: string;
  ownerCreated?: string;
  commits?: number;
  firstCommit?: string;
  /** Other refs that exist (branches, tags, commits); the default branch always does. */
  refs?: string[];
  /** The tarball's bytes; a function sees the ref asked for. */
  tarball?: Buffer | ((ref: string) => Buffer);
  /** The repository has no commits (the commit list answers 409). */
  empty?: boolean;
}

export interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
}

export const DAY = 86_400_000;
export const daysAgo = (n: number): string => new Date(Date.now() - n * DAY).toISOString();

export class FakeGithub {
  readonly repos = new Map<string, FakeRepo>();
  readonly seen: Seen[] = [];
  /** Answers a request itself when it returns true (to make a status, a hang or an endless body). */
  override?: (req: IncomingMessage, res: ServerResponse, path: string) => boolean;
  private server?: Server;
  private readonly open = new Set<ServerResponse>();
  base = '';

  add(repo: FakeRepo): this {
    this.repos.set(`${repo.owner}/${repo.name}`.toLowerCase(), repo);
    return this;
  }

  get endpoints(): Endpoints {
    return { origin: this.base, hosts: new Set([new URL(this.base).host]) };
  }

  paths(): string[] {
    return this.seen.map((s) => s.url.split('?')[0]!);
  }

  async start(): Promise<this> {
    this.server = createServer((req, res) => {
      this.open.add(res);
      res.on('close', () => this.open.delete(res));
      this.handle(req, res);
    });
    await new Promise<void>((resolve) => this.server!.listen(0, '127.0.0.1', resolve));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    return this;
  }

  async stop(): Promise<void> {
    for (const res of this.open) res.destroy();
    this.server?.closeAllConnections();
    await new Promise<void>((resolve) => (this.server ? this.server.close(() => resolve()) : resolve()));
  }

  private json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers }).end(JSON.stringify(body));
  }

  private handle(req: IncomingMessage, res: ServerResponse): void {
    this.seen.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers });
    const url = new URL(req.url ?? '/', this.base);
    const path = url.pathname;
    if (this.override?.(req, res, path)) return;
    let m: RegExpMatchArray | null;
    if ((m = path.match(/^\/users\/([^/]+)$/))) {
      const owner = m[1]!.toLowerCase();
      const repo = [...this.repos.values()].find((r) => r.owner.toLowerCase() === owner);
      if (!repo) return this.json(res, 404, { message: 'Not Found' });
      return this.json(res, 200, { login: repo.owner, type: repo.ownerType ?? 'User', created_at: repo.ownerCreated ?? '2015-03-01T10:00:00Z' });
    }
    if ((m = path.match(/^\/repos\/([^/]+)\/([^/]+)$/))) {
      const repo = this.repos.get(`${m[1]}/${m[2]}`.toLowerCase());
      if (!repo) return this.json(res, 404, { message: 'Not Found' });
      return this.json(res, 200, {
        full_name: `${repo.owner}/${repo.name}`,
        default_branch: repo.defaultBranch ?? 'main',
        stargazers_count: repo.stars ?? 12,
        forks_count: repo.forks ?? 3,
        created_at: repo.createdAt ?? '2024-01-10T09:00:00Z',
        pushed_at: repo.pushedAt ?? '2026-11-01T09:00:00Z',
        archived: false,
        fork: false,
        private: false,
        owner: { login: repo.owner, type: repo.ownerType ?? 'User' },
      });
    }
    if ((m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/commits$/))) {
      const repo = this.repos.get(`${m[1]}/${m[2]}`.toLowerCase());
      if (!repo) return this.json(res, 404, { message: 'Not Found' });
      if (repo.empty) return this.json(res, 409, { message: 'Git Repository is empty.' });
      const sha = url.searchParams.get('sha');
      if (sha !== null && sha !== (repo.defaultBranch ?? 'main') && !(repo.refs ?? []).includes(sha)) return this.json(res, 422, { message: 'No commit found for SHA' });
      const total = repo.commits ?? 40;
      const page = Number(url.searchParams.get('page') ?? '1');
      const headers: Record<string, string> = {};
      if (total > 1) headers.link = `<${this.base}/repositories/1/commits?per_page=1&sha=x&page=2>; rel="next", <${this.base}/repositories/1/commits?per_page=1&sha=x&page=${total}>; rel="last"`;
      const date = page >= total ? (repo.firstCommit ?? '2024-01-10T09:00:00Z') : '2026-11-01T09:00:00Z';
      return this.json(res, 200, [{ sha: 'a'.repeat(40), commit: { author: { date }, committer: { date } } }], headers);
    }
    if ((m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/tarball(?:\/(.+))?$/))) {
      const repo = this.repos.get(`${m[1]}/${m[2]}`.toLowerCase());
      if (!repo) return this.json(res, 404, { message: 'Not Found' });
      const ref = decodeURIComponent(m[3] ?? repo.defaultBranch ?? 'main');
      if (ref !== (repo.defaultBranch ?? 'main') && !(repo.refs ?? []).includes(ref)) return this.json(res, 404, { message: 'Not Found' });
      res.writeHead(302, { location: `${this.base}/codeload/${repo.owner}/${repo.name}/legacy.tar.gz/${encodeURIComponent(ref)}` }).end();
      return;
    }
    if ((m = path.match(/^\/codeload\/([^/]+)\/([^/]+)\/legacy\.tar\.gz\/(.+)$/))) {
      const repo = this.repos.get(`${m[1]}/${m[2]}`.toLowerCase());
      if (!repo?.tarball) return this.json(res, 404, { message: 'Not Found' });
      const body = typeof repo.tarball === 'function' ? repo.tarball(decodeURIComponent(m[3]!)) : repo.tarball;
      res.writeHead(200, { 'content-type': 'application/x-gzip', 'content-length': String(body.length) }).end(body);
      return;
    }
    this.json(res, 404, { message: 'Not Found' });
  }
}

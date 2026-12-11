// The skillscan engine, run in a worker thread with a time limit and a memory limit.
import { Worker } from 'node:worker_threads';

/**
 * The scanner thread's heap cap. A scan also holds the download and its expansion (at most 20 and
 * 32 MiB, see archive.ts) and the process has the SDK and the MCP server in it. With this cap a
 * hostile input at every limit measured about 465 MB for the whole process, in a container of at
 * least 1024 MB (actor.json), and only one scan runs at a time (limiter.ts).
 */
export const WORKER_MEMORY_MB = 192;

export interface EngineOptions {
  /** Repository facts, in the scanner's provenance format. */
  provenance?: Record<string, unknown>;
  /** The scan's clock (ISO), so the ages in the report are as of this scan. */
  now?: string;
}

export type EngineResult = { ok: true; reports: Array<Record<string, unknown>> } | { ok: false; error: 'time_limit' | 'engine_error'; message: string };

/** Scans each folder in order; the reports come back in the same order. */
export type EngineRunner = (dirs: string[], options: EngineOptions, timeoutMs: number) => Promise<EngineResult>;

const DEFAULT_WORKER = new URL('./engine-worker.ts', import.meta.url);

export async function runEngine(dirs: string[], options: EngineOptions, timeoutMs: number, workerUrl: URL = DEFAULT_WORKER): Promise<EngineResult> {
  const worker = new Worker(workerUrl, { workerData: { dirs, options: { allowHosts: [], ...options } }, resourceLimits: { maxOldGenerationSizeMb: WORKER_MEMORY_MB }, stdout: false, stderr: false });
  return new Promise<EngineResult>((resolve) => {
    let done = false;
    const finish = (result: EngineResult) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      void worker.terminate();
      resolve(result);
    };
    const timer = setTimeout(() => finish({ ok: false, error: 'time_limit', message: 'The scanner did not finish in time.' }), Math.max(1, timeoutMs));
    worker.once('message', (m: unknown) => {
      const msg = m as { ok?: unknown; reports?: unknown; message?: unknown } | null;
      if (msg && msg.ok === true && Array.isArray(msg.reports) && msg.reports.length === dirs.length && msg.reports.every((r) => r !== null && typeof r === 'object')) finish({ ok: true, reports: msg.reports as Array<Record<string, unknown>> });
      else if (msg && msg.ok === false && typeof msg.message === 'string') finish({ ok: false, error: 'engine_error', message: msg.message.slice(0, 300) });
      else finish({ ok: false, error: 'engine_error', message: 'The scanner answered in a shape this Actor does not read.' });
    });
    worker.once('error', (error) => finish({ ok: false, error: 'engine_error', message: `The scanner stopped (${(error as NodeJS.ErrnoException).code ?? (error as Error).name}).` }));
    worker.once('exit', () => finish({ ok: false, error: 'engine_error', message: 'The scanner stopped without an answer.' }));
  });
}

// Runs in a worker thread (engine.ts starts it): the skillscan engine, in process, over the folders
// it is given. The engine reads files and never runs them, never opens a connection and starts no
// process; being in a worker means a pattern that takes a very long time on a hostile line is
// stopped by the thread's owner, not waited for.
import { parentPort, workerData } from 'node:worker_threads';
import { scan } from '../../../src/index.mjs';

interface Job {
  dirs: string[];
  options: Record<string, unknown>;
}

const { dirs, options } = workerData as Job;
try {
  const reports = dirs.map((dir) => scan(dir, options));
  parentPort!.postMessage({ ok: true, reports });
} catch (error) {
  parentPort!.postMessage({ ok: false, message: String((error as Error)?.message ?? error).replace(/^skillscan:\s*/, '') });
}

// TEST ONLY: a worker that answers in a shape nobody asked for.
import { parentPort } from 'node:worker_threads';
parentPort!.postMessage({ surprise: true });

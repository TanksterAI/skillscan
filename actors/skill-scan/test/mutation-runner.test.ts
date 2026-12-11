// The mutation runner (test/mutation.ts) must put a mutated source file back even when it is
// stopped mid-run (SIGTERM or SIGINT, as a tool timeout or Ctrl-C does). The test runs it on a copy
// of the Actor in a temporary directory, so the real sources are never touched, stops it while the
// first mutant is applied, and checks the copy's file is back as it was.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ACTOR_DIR = fileURLToPath(new URL('..', import.meta.url));
const REPO_ROOT = join(ACTOR_DIR, '..', '..');
const roots: string[] = [];
after(() => roots.forEach((r) => rmSync(r, { recursive: true, force: true })));

function copyOfActor(): string {
  const root = mkdtempSync(join(tmpdir(), 'mutation-runner-'));
  roots.push(root);
  const actor = join(root, 'actors', 'skill-scan');
  mkdirSync(actor, { recursive: true });
  for (const part of ['src', 'test', '.actor', 'package.json']) cpSync(join(ACTOR_DIR, part), join(actor, part), { recursive: true });
  symlinkSync(join(ACTOR_DIR, 'node_modules'), join(actor, 'node_modules'));
  // The shared code is only read by the first mutant's tests, never mutated by it.
  symlinkSync(join(REPO_ROOT, 'src'), join(root, 'src'));
  cpSync(join(REPO_ROOT, 'package.json'), join(root, 'package.json'));
  return actor;
}

for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  test(`stopped with ${signal} while a mutant is applied, the runner restores the file`, async () => {
    const actor = copyOfActor();
    const file = join(actor, 'src', 'billing.ts');
    const original = readFileSync(file, 'utf8');
    const child = spawn(process.execPath, [join(actor, 'test', 'mutation.ts')], {
      env: { ...process.env, MUTATION_ACTOR_DIR: actor, MUTATION_ONLY: '1', MUTATION_SKIP_BASELINE: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    let mutatedSeen = false;
    const exited = new Promise<number | null>((resolve) => child.once('exit', (code) => resolve(code)));
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`the runner never applied a mutant:\n${output}`));
      }, 60_000);
      const onData = (d: Buffer) => {
        output += d;
        if (output.includes('applied mutant 1')) {
          clearTimeout(timer);
          mutatedSeen = readFileSync(file, 'utf8') !== original;
          child.kill(signal);
          resolve();
        }
      };
      child.stdout!.on('data', onData);
      child.stderr!.on('data', (d) => (output += d));
    });
    const code = await exited;
    assert.equal(mutatedSeen, true, 'positive control: the file was mutated while the mutant ran');
    assert.equal(readFileSync(file, 'utf8'), original, `the file is restored:\n${output}`);
    assert.notEqual(code, 0, 'a stopped run does not report success');
  });
}

// Regenerates docs/example-report-malicious.{txt,json} from the generated malicious fixture.
// The fixture is scanned by RELATIVE path from the repo root so no local absolute path ends up in the committed reports.
// Usage: npm run fixtures && npm run example-report
import { spawnSync } from 'node:child_process';
import { writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const target = 'test/fixtures/malicious-skill';
if (!existsSync(join(root, target))) { process.stderr.write('fixture missing: run `npm run fixtures` first\n'); process.exit(2); }
const run = (extra) => spawnSync(process.execPath, ['bin/skillscan.mjs', target, ...extra], { cwd: root, encoding: 'utf8' });
const json = run(['--json']); const txt = run([]);
if (json.status > 1 || txt.status > 1) { process.stderr.write(`scan failed: ${json.stderr}${txt.stderr}\n`); process.exit(2); }
import { homedir } from 'node:os';
// Evidence lines legitimately quote paths from the hostile fixture (e.g. /tmp/.x); what must not appear is THIS machine's repo or home path.
const LOCAL = [root, homedir(), process.cwd()].filter((p) => p && p.length > 4);
for (const [name, body] of [['json', json.stdout], ['txt', txt.stdout]]) {
  if (LOCAL.some((p) => body.includes(p))) { process.stderr.write(`refusing to write: the ${name} report contains an absolute local path\n`); process.exit(2); }
  writeFileSync(join(root, `docs/example-report-malicious.${name}`), body);
}
process.stdout.write('wrote docs/example-report-malicious.{json,txt}\n');

#!/usr/bin/env node
import { writeFileSync, lstatSync } from 'node:fs';
import { scan } from '../src/index.mjs';
import { renderHuman, VERSION } from '../src/report.mjs';
import { SEVERITIES, sevRank } from '../src/util.mjs';

const USAGE = `skillscan ${VERSION} - offline advisory scanner for Claude Code skills and plugins

Usage: skillscan <dir> [options]

  --json                 print the JSON report instead of the human summary
  --fail-on <severity>   exit 1 if any finding is at or above: info | low | medium | high
  --allow-host <host>    treat a host as expected for network calls (repeatable; subdomains match)
  --provenance <file>    JSON file of repo metadata YOU supply (never fetched); see README
  --out <file>           also write the JSON report to a new file (refuses to overwrite an existing file)
  --force                with --out, replace an existing regular file (never a symlink)
  --max-files <n>        file-count cap (default 500)
  --max-file-bytes <n>   per-file text scan cap (default 1048576)
  --version, --help

Output is advisory evidence, not a safety verdict. Exit codes: 0 ok, 1 findings at/above --fail-on, 2 usage error.
`;

function fail(msg) { process.stderr.write(`skillscan: ${msg}\n\n${USAGE}`); process.exit(2); }

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) { process.stdout.write(USAGE); process.exit(0); }
if (args.includes('--version')) { process.stdout.write(`${VERSION}\n`); process.exit(0); }

let dir = null; let json = false; let failOn = null; let out = null; let force = false;
const options = { allowHosts: [] };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  const val = () => { if (i + 1 >= args.length) fail(`${a} needs a value`); return args[++i]; };
  if (a === '--json') json = true;
  else if (a === '--fail-on') { failOn = val(); if (!SEVERITIES.includes(failOn)) fail(`--fail-on must be one of ${SEVERITIES.join(', ')}`); }
  else if (a === '--allow-host') options.allowHosts.push(val());
  else if (a === '--provenance') options.provenance = val();
  else if (a === '--out') out = val();
  else if (a === '--force') force = true;
  else if (a === '--max-files' || a === '--max-file-bytes') {
    const n = Number(val());
    if (!Number.isInteger(n) || n < 1) fail(`${a} needs a positive integer`);
    options[a === '--max-files' ? 'maxFiles' : 'maxFileBytes'] = n;
  } else if (a.startsWith('-')) fail(`unknown option ${a}`);
  else if (dir === null) dir = a;
  else fail('only one directory can be scanned at a time');
}
if (dir === null) fail('missing <dir>');
if (out) {
  let st = null;
  try { st = lstatSync(out); } catch { /* does not exist: fine */ }
  if (st && st.isSymbolicLink()) fail(`${out} is a symbolic link; refusing to write through it`);
  if (st && !force) fail(`${out} already exists; refusing to overwrite it (pass --force to replace a regular file)`);
  if (st && !st.isFile()) fail(`${out} is not a regular file`);
}

let report;
try { report = scan(dir, options); } catch (e) { fail(String(e.message ?? e).replace(/^skillscan:\s*/, '')); }

if (out) writeFileSync(out, JSON.stringify(report, null, 2) + '\n', { flag: force ? 'w' : 'wx' });
process.stdout.write(json ? JSON.stringify(report, null, 2) + '\n' : renderHuman(report));
if (failOn && report.findings.some((f) => sevRank(f.severity) >= sevRank(failOn))) process.exit(1);

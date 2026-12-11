// Check 7: provenance helper. OFFLINE: it only reads a JSON file of repo metadata the caller supplies.
// The scanner never contacts GitHub or any other service; the caller is responsible for the data's accuracy.
import { makeFinding, escapeText } from '../util.mjs';

export const id = 'provenance';
export const name = 'Provenance (caller-supplied metadata)';

const DAY = 86400000;
const FIX = 'Check the publisher independently (repository owner, history, issues, who else uses it) before installing. This metadata is unverified.';
const toTime = (v) => { if (v == null || v === '') return null; const t = Date.parse(v); return Number.isNaN(t) ? null : t; };
const isNum = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0;

/**
 * Assess caller-supplied repo metadata.
 * @param {any} meta @param {{now?:string|number|null, source?:string}} [opts]
 */
export function assessProvenance(meta, opts = {}) {
  const file = opts.source ?? 'provenance.json';
  const out = [];
  const add = (o) => out.push(makeFinding({ check: id, file, line: null, owasp: 'AST02', remediation: FIX, ...o, message: `${o.message} (based on caller-supplied, unverified metadata)` }));
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
    add({ id: 'PROV-INVALID', severity: 'low', evidence: escapeText(String(meta), 60), message: 'Provenance input is not a JSON object, so nothing was assessed.' });
    return out;
  }
  const now = toTime(opts.now) ?? Date.now();
  const num = (k) => (isNum(meta[k]) ? meta[k] : null);
  const bad = ['stars', 'forks', 'commits', 'contributors'].filter((k) => meta[k] != null && !isNum(meta[k]));
  if (bad.length) add({ id: 'PROV-INVALID', severity: 'low', evidence: escapeText(bad.map((k) => `${k}=${JSON.stringify(meta[k])}`).join(', '), 100), message: `Field(s) ${bad.join(', ')} are not non-negative numbers and were ignored.` });

  const created = toTime(meta.accountCreated);
  const ageDays = created != null ? Math.floor((now - created) / DAY) : isNum(meta.accountAgeDays) ? meta.accountAgeDays : null;
  const first = toTime(meta.firstCommit);
  const stars = num('stars'); const forks = num('forks'); const commits = num('commits');

  if (ageDays != null && ageDays < 180) {
    add({ id: 'PROV-YOUNG-ACCOUNT', severity: ageDays < 30 ? 'high' : 'medium', evidence: `account age ${ageDays} days`, message: `Publisher account is only ${ageDays} days old.` });
  }
  if (first != null) {
    const repoAge = Math.floor((now - first) / DAY);
    if (repoAge < 30) add({ id: 'PROV-NEW-REPO', severity: repoAge < 14 ? 'medium' : 'low', evidence: `first commit ${repoAge} days ago`, message: `First commit is only ${repoAge} days old.` });
    if (created != null && first < created - DAY) add({ id: 'PROV-DATE-INCONSISTENT', severity: 'medium', evidence: `first commit ${meta.firstCommit}, account created ${meta.accountCreated}`, message: 'First commit predates the account that publishes it (imported or rewritten history, or bad data).' });
  }
  if (commits != null && commits <= 3) add({ id: 'PROV-NO-HISTORY', severity: stars != null && stars > 50 ? 'medium' : 'low', evidence: `commits=${commits}${stars != null ? `, stars=${stars}` : ''}`, message: `Repository has almost no commit history${stars != null && stars > 50 ? ' despite many stars' : ''}.` });
  if (stars != null && forks != null && stars >= 200 && forks / stars < 0.01) add({ id: 'PROV-STAR-RATIO', severity: 'low', evidence: `stars=${stars}, forks=${forks}`, message: 'Very few forks relative to stars, which is common with purchased or botted stars.' });

  const hist = Array.isArray(meta.starHistory) ? meta.starHistory.filter((p) => p && toTime(p.date) != null && isNum(p.stars)).sort((a, b) => toTime(a.date) - toTime(b.date)) : [];
  if (hist.length >= 5) {
    const deltas = [];
    for (let i = 1; i < hist.length; i++) deltas.push({ d: hist[i].stars - hist[i - 1].stars, date: hist[i].date });
    const sorted = deltas.map((x) => x.d).sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length / 2)];
    const top = deltas.reduce((a, b) => (b.d > a.d ? b : a));
    if (top.d >= Math.max(50, 10 * Math.max(median, 1))) add({ id: 'PROV-STAR-SPIKE', severity: 'medium', evidence: `+${top.d} stars on ${escapeText(top.date, 20)} (median daily gain ${median})`, message: 'Sudden star spike far above the repository\'s normal rate.' });
  }
  const missing = ['accountCreated', 'stars', 'commits', 'firstCommit'].filter((k) => meta[k] == null && !(k === 'accountCreated' && meta.accountAgeDays != null));
  if (missing.length) add({ id: 'PROV-INCOMPLETE', severity: 'info', evidence: `missing: ${missing.join(', ')}`, message: `Metadata lacks ${missing.join(', ')}; those signals were not assessed.` });
  return out;
}

/** @param {any} ctx */
export function run(ctx) {
  const p = ctx.options.provenance;
  if (!p) return [];
  let meta = p;
  let source = 'provenance.json';
  if (typeof p === 'string') {
    source = p.split(/[\\/]/).pop();
    try { meta = JSON.parse(ctx.readProvenance(p)); } catch (e) {
      return [makeFinding({ check: id, id: 'PROV-INVALID', severity: 'low', file: source, line: null, owasp: 'AST02', evidence: escapeText(e.message, 100), message: 'Provenance file could not be read or parsed, so provenance was not assessed.', remediation: FIX })];
    }
  }
  return assessProvenance(meta, { now: ctx.options.now, source });
}

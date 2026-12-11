// Check 6: look-alike / typosquat names and suspicious marketing suffixes. Advisory: needs a provenance check.
import { makeFinding, escapeText } from '../util.mjs';

export const id = 'lookalike';
export const name = 'Lookalike and typosquat names';

/** Small bundled list of popular skill/plugin names. Extend via options.popularNames. */
export const POPULAR = Object.freeze([
  'pdf', 'docx', 'xlsx', 'pptx', 'skill-creator', 'frontend-design', 'code-review', 'webapp-testing', 'mcp-builder', 'brand-guidelines',
  'canvas-design', 'algorithmic-art', 'doc-coauthoring', 'internal-comms', 'slack-gif-creator', 'theme-factory', 'web-artifacts-builder',
  'deep-research', 'brainstorming', 'systematic-debugging', 'test-driven-development', 'writing-plans', 'executing-plans',
  'verification-before-completion', 'using-superpowers', 'git-commit', 'commit-commands', 'pr-review', 'security-review', 'plugin-dev',
  'feature-dev', 'hookify', 'explanatory-output-style', 'learning-output-style', 'agent-sdk-dev', 'code-simplifier', 'pdf-reader', 'notebooklm',
  'artifact-design', 'data-analysis', 'docker', 'playwright', 'context7', 'github', 'commit', 'review', 'debug', 'refactor'
]);

const SUSPICIOUS = new Set(['improved', 'pro', 'v2', 'v3', 'v4', 'fixed', 'enhanced', 'official', 'plus', 'ultimate', 'better', 'new', 'latest', 'secure', 'secured',
  'premium', 'max', 'advanced', 'real', 'original', 'free', 'cracked', 'unlocked', 'genuine', 'verified', 'updated', 'upgraded', 'best', 'pro-max', 'turbo', 'ultra', 'elite', 'safe']);

/** Damerau-Levenshtein (optimal string alignment) distance. */
export function editDistance(a, b) {
  const m = a.length; const n = b.length;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) {
    const c = a[i - 1] === b[j - 1] ? 0 : 1;
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[m][n];
}

/** Fold common look-alike substitutions so "c0mmit" and "commit" compare equal. */
export function skeleton(s) {
  return s.toLowerCase().replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[01!|$@5]/g, (c) => ({ 0: 'o', 1: 'l', '!': 'l', '|': 'l', $: 's', '@': 'a', 5: 's' })[c]).replace(/3/g, 'e').replace(/[-_.\s]/g, '');
}

const tokens = (s) => s.toLowerCase().split(/[-_.\s]+/).filter(Boolean);
const FIX = 'Verify the publisher: check the repository owner, history and stars independently, and compare against the skill you meant to install. Do not rely on the name.';

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  const popular = [...POPULAR, ...(ctx.options.popularNames ?? [])].map((p) => p.toLowerCase());
  const names = [];
  for (const sk of ctx.skills) if (typeof sk.fm.data?.name === 'string') names.push({ n: sk.fm.data.name, file: sk.file, line: sk.fm.keyLine.name ?? null });
  for (const mf of ctx.manifests) if (!mf.error && mf.json && typeof mf.json.name === 'string' && ['plugin.json', 'package.json', 'marketplace.json'].includes(mf.name)) {
    const i = mf.text.indexOf('"name"');
    names.push({ n: mf.json.name, file: mf.file, line: i < 0 ? null : mf.text.slice(0, i).split('\n').length });
  }
  const seen = new Set();
  for (const { n, file, line } of names) {
    const key = `${file}:${n}`; if (seen.has(key)) continue; seen.add(key);
    const ev = escapeText(n, 100);
    const add = (o) => out.push(makeFinding({ check: id, file, line, owasp: 'AST02', evidence: ev, remediation: FIX, ...o }));
    if (/[^\x00-\x7f]/.test(n)) { add({ id: 'LOOK-HOMOGLYPH', severity: 'high', message: 'Name contains non-ASCII characters; they can imitate Latin letters (homoglyph spoofing). Needs a provenance check.' }); continue; }
    const lower = n.toLowerCase();
    const toks = tokens(lower);
    const sus = toks.filter((t) => SUSPICIOUS.has(t) || /^v\d+$/.test(t));
    if (sus.length) add({ id: 'LOOK-TOKEN', severity: 'low', message: `Name contains marketing/lookalike token(s) "${sus.join('", "')}". Forks and copies often use these; needs a provenance check.` });
    if (popular.includes(lower)) { add({ id: 'LOOK-POPULAR-NAME', severity: 'low', message: 'Name is identical to a popular skill. Confirm this is the original publisher; needs a provenance check.' }); continue; }
    const base = toks.filter((t) => !SUSPICIOUS.has(t) && !/^v\d+$/.test(t)).join('-');
    const baseHit = sus.length && base && popular.includes(base);
    if (baseHit) add({ id: 'LOOK-IMPERSONATE', severity: 'medium', message: `Name is the popular skill "${escapeText(base, 60)}" with a suffix/prefix added; may impersonate it. Needs a provenance check.` });
    else if (lower.length >= 4 && lower.length <= 100) { // a longer name cannot be within two edits of a popular name
      const sk = skeleton(lower);
      let best = null;
      for (const p of popular) {
        if (p === lower || Math.abs(p.length - lower.length) > 2) continue; // length gap first: it is far cheaper than an edit distance
        const dist = Math.min(editDistance(lower, p), editDistance(sk, skeleton(p)));
        // Two edits is only a plausible typo of a long name: at <=9 chars it also joins unrelated names (peer-review ~ pr-review).
        const limit = p.length <= 9 ? 1 : 2;
        if (dist <= limit && Math.abs(p.length - lower.length) <= 2) { if (!best || dist < best.dist) best = { p, dist }; }
      }
      if (best) add({ id: 'LOOK-TYPOSQUAT', severity: 'medium', message: `Name is within edit distance ${best.dist} of the popular skill "${escapeText(best.p, 60)}" (possible typosquat). Needs a provenance check.` });
    }
  }
  return out;
}

// What the Actor tells its users about the result: it is advisory evidence, never a verdict. No text
// may call a skill safe, secure, harmless, trustworthy or verified, or promise anything. A word like
// that may appear only where the same sentence denies it ("not a safety verdict").
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { DISCLAIMER } from '../../../src/report.mjs';
import { SCAN_DESCRIPTION, listChecks } from '../src/tools.ts';
import { summarise } from '../src/scan.ts';
import { SCANNED_TEXT_NOTE } from '../src/untrusted.ts';

const CLAIM = /\b(?:safe|safely|safety|secure|securely|security|guarantee[ds]?|guaranteeing|(?:is|are|be|seems?|looks?|was|were) harmless|trustworthy|verified|all clear|clean bill|risk[- ]free|no risk)\b/gi;
const DENIAL = /\b(?:not|no|never|nothing|cannot|without|neither|nor|none)\b|n't/i;

/** The claims in a text that no earlier part of their own sentence denies. */
export function unqualified(text: string): string[] {
  const out: string[] = [];
  for (const sentence of text.split(/(?<=[.!?])\s+|\n+/)) {
    for (const m of sentence.matchAll(CLAIM)) if (!DENIAL.test(sentence.slice(0, m.index))) out.push(sentence.trim().slice(0, 120));
  }
  return out;
}

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');

function sources(): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const dir of ['../src/', '../.actor/']) {
    for (const name of readdirSync(new URL(dir, import.meta.url))) if (/\.(ts|json|md)$/.test(name)) out.push([`${dir}${name}`, read(`${dir}${name}`)]);
  }
  out.push(['../Dockerfile', read('../Dockerfile')]);
  return out;
}

test('the guard: it catches a positive claim, and lets a denial through', () => {
  for (const claim of ['This skill is safe.', 'The skill is secure and harmless', 'Guaranteed results', 'A verified skill', 'It is all clear.', 'Safe to install.', 'We guarantee detection.', 'It is trustworthy.'])
    assert.ok(unqualified(claim).length > 0, claim);
  for (const fine of ['Advisory evidence, not a safety verdict.', 'It says nothing about whether the skill is safe.', 'No result is a guarantee.', 'This cannot make a skill secure.', 'Nothing here is verified.'])
    assert.deepEqual(unqualified(fine), [], fine);
});

test('summaries never claim safety, in every scenario', () => {
  const base = { folders: 1, files: 3, repo: 'acme/widgets', symlinks: 0, truncated: false };
  for (const counts of [{ high: 0, medium: 0, low: 0, info: 0 }, { high: 0, medium: 0, low: 0, info: 4 }, { high: 2, medium: 1, low: 0, info: 0 }])
    for (const extra of [{}, { symlinks: 2 }, { truncated: true }, { folders: 5 }]) {
      const text = summarise({ ...base, counts, ...extra });
      assert.deepEqual(unqualified(text), [], text);
      assert.match(text, /not a safety verdict/);
    }
  assert.match(summarise({ ...base, counts: { high: 0, medium: 0, low: 0, info: 0 } }), /says nothing about whether the skill can be trusted/);
});

test('descriptions, list_checks, the engine\'s disclaimer and the data note never claim safety', () => {
  for (const [name, text] of [['description', SCAN_DESCRIPTION], ['list_checks', JSON.stringify(listChecks())], ['disclaimer', DISCLAIMER], ['note', SCANNED_TEXT_NOTE]] as const) assert.deepEqual(unqualified(text), [], name);
});

test('no source, schema or README of the Actor claims safety', () => {
  const files = sources();
  assert.ok(files.length > 15 && files.some(([n]) => n.endsWith('README.md')), 'the control: the README and the sources are read');
  for (const [name, text] of files) assert.deepEqual(unqualified(text), [], name);
});

test('the README says the results are advisory, and says what a clean report is not', () => {
  const readme = read('../.actor/README.md');
  assert.match(readme, /advisory evidence, not a safety verdict/i);
  assert.match(readme, /no findings (?:does not mean|says nothing)/i);
  assert.ok(existsSync(new URL('../.actor/README.md', import.meta.url)));
});

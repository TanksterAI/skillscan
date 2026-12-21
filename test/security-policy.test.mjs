// SECURITY.md must not ask for a vulnerability to be reported in public, in any of the usual wordings.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// A sentence that asks for a report in public: it names a public place, or a verb of filing and an issue,
// and does not forbid it.
const asksInPublic = (t) => t.split(/(?<=[.!?])\s+/).filter((s) => /\bpublic(?:ly)? (?:issue|pull request|discussion)|\b(?:open|file|create|raise|post|submit)\b[^.]*\bissue\b/i.test(s) && !/\b(?:do not|never)\b/i.test(s));

test('the check catches other wordings, and allows a prohibition', () => {
  for (const s of ['File a public issue with vulnerability details.', 'Please raise an issue describing the flaw.', 'Post it in a public discussion.']) assert.equal(asksInPublic(s).length, 1, s);
  assert.equal(asksInPublic('Do not post details of a vulnerability in a public issue or pull request.').length, 0);
});

test('SECURITY.md never asks for a report in public', () => {
  assert.deepEqual(asksInPublic(readFileSync(new URL('../SECURITY.md', import.meta.url), 'utf8')), []);
});

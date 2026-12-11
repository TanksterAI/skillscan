import { isHidden } from './ranges.mjs';

export const SEVERITIES = ['info', 'low', 'medium', 'high'];
export const sevRank = (s) => SEVERITIES.indexOf(s);
export const EVIDENCE_CAP = 160;

/** Split on LF, CRLF or lone CR so line numbers match what editors show. */
export const splitLines = (text) => text.split(/\r\n|\n|\r/);

const needsEscape = (cp) =>
  cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029 ||
  (cp >= 0xd800 && cp <= 0xdfff) || (cp & 0xfffe) === 0xfffe || (cp >= 0xfdd0 && cp <= 0xfdef) || isHidden(cp);

/**
 * Make untrusted text safe to print: control characters, invisible/format characters,
 * lone surrogates and backslashes are shown as escapes. Output is capped at `cap` characters.
 * @param {string} str @param {number} [cap]
 */
export function escapeText(str, cap = EVIDENCE_CAP) {
  let out = '';
  const chars = [...String(str)];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    let piece;
    if (ch === '\\') piece = '\\\\';
    else if (ch === '\n') piece = '\\n';
    else if (ch === '\r') piece = '\\r';
    else if (ch === '\t') piece = '\\t';
    else if (needsEscape(cp)) piece = `\\u{${cp.toString(16).toUpperCase()}}`;
    else piece = ch;
    if (out.length + piece.length > cap) return `${out}...[+${chars.length - i}]`;
    out += piece;
  }
  return out;
}

/**
 * A short, capped, escaped excerpt of `line` centred on a match.
 * @param {string} line @param {number} idx @param {number} len @param {number} [cap]
 */
export function excerptAround(line, idx, len, cap = EVIDENCE_CAP) {
  const half = Math.max(10, Math.floor((cap - len) / 2));
  let start = Math.max(0, idx - half);
  let end = Math.min(line.length, idx + len + half);
  // Do not cut a word in half at either edge of the padding (the match itself is never trimmed).
  const ws = /\s/;
  if (start > 0 && !ws.test(line[start - 1]) && !ws.test(line[start])) {
    let k = start; while (k < idx && !ws.test(line[k])) k++;
    if (k < idx) start = k + 1;
  }
  if (end < line.length && !ws.test(line[end]) && !ws.test(line[end - 1])) {
    let k = end; const floor = idx + len; while (k > floor && !ws.test(line[k - 1])) k--;
    if (k > floor) end = k - 1;
  }
  const raw = line.slice(start, end).trim();
  return (start > 0 ? '...' : '') + escapeText(raw, cap) + (end < line.length ? '...' : '');
}

/**
 * Final-pass sanitiser: replaces raw control/invisible characters with escapes without
 * touching backslashes (so already-escaped text is not escaped twice).
 */
export function scrub(str, { keepNewlines = false } = {}) {
  let out = '';
  for (const ch of String(str)) {
    const cp = ch.codePointAt(0);
    if (keepNewlines && ch === '\n') out += ch;
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += keepNewlines ? '  ' : '\\t';
    else if (needsEscape(cp)) out += `\\u{${cp.toString(16).toUpperCase()}}`;
    else out += ch;
  }
  return out;
}

const HEAD = (s) => (s.length ? s : '');
/**
 * Build a finding. `evidence` must already be escaped (use excerptAround/escapeText).
 */
export function makeFinding(o) {
  const f = {
    id: o.id,
    severity: o.severity,
    file: o.file,
    line: o.line ?? null,
    evidence: HEAD(o.evidence ?? ''),
    owasp: o.owasp,
    message: o.message,
    remediation: o.remediation,
    check: o.check
  };
  if (o.downgraded) f.downgraded = true;
  return f;
}

/** Lower a severity by `steps` levels, bottoming out at info. */
export const lower = (sev, steps = 2) => SEVERITIES[Math.max(0, sevRank(sev) - steps)];

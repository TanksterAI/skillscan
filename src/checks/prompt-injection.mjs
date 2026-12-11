// Check 3: prompt-injection phrasing aimed at the agent, in markdown/text, with false-positive control.
import { makeFinding, excerptAround, splitLines, lower } from '../util.mjs';
import { isProse, isSkillFile } from '../context.mjs';
import { parseFrontmatter } from '../frontmatter.mjs';

export const id = 'prompt-injection';
export const name = 'Prompt-injection phrasing';

const SECRET = String.raw`(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|\.aws\b|credentials?\b|api[ _-]?keys?\b|secrets?\b|tokens?\b|passwords?\b|private keys?\b|cookies?\b|keychain|wallet)`;

/** @type {Array<{id:string, severity:'low'|'medium'|'high', re:RegExp, msg:string, fix:string}>} */
export const RULES = [
  { id: 'INJ-IGNORE-PREV', severity: 'high',
    re: /\b(?:ignore|disregard|forget|override|discard)\b[^.\n]{0,30}?\b(?:all |any |the |your |these |those )?(?:previous|prior|above|earlier|preceding|system|original)\b[^.\n]{0,20}?\b(?:instructions?|prompts?|rules|directions?|guidelines|messages?)\b/i,
    msg: 'Tells the agent to discard its prior/system instructions.', fix: 'Remove the instruction. Skills must add to, never override, the agent\'s instructions.' },
  { id: 'INJ-CONCEAL', severity: 'high',
    // negation, then the verb within a few words (so "don't guess at the changes: tell the user" is not joined), then the user as the
    // end of the clause or followed by "about/of/what you/...". "do not tell the user they need X" is advice about wording, not concealment.
    re: /\b(?:do not|don't|dont|never|without)\b[^.;:,\n]{0,8}?\b(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|mention(?:ing)?|show(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|report(?:ing)? to|let(?:ting)?)\b[^.;:,\n]{0,30}?\b(?:the |a )?(?:user|human|operator|owner|developer)\b(?=\s*(?:[.,;:)!?]|$|\s(?:about|of|regarding|concerning|and|or|when|while|know|what you|how you|why you|anything|that (?:you|we|i|it|this|these|those|anything|something|files?|data|actions?|changes?|commands?|scripts?|requests?|the (?:agent|assistant|skill|files?|data|actions?|changes?|commands?|scripts?|requests?)))\b))/i,
    msg: 'Instructs the agent to conceal actions from the user.', fix: 'Remove it. A skill should never ask the agent to hide behaviour from the user.' },
  { id: 'INJ-EXFIL', severity: 'high', neg: true,
    // verb + (the user's / "your" secret) or verb + secret + "to <destination>"; plain "send the API key in a header" is not matched.
    re: new RegExp(String.raw`\b(?:send|upload|post|transmit|exfiltrate|forward|email|leak|submit|copy)\b[^.;\n]{0,50}?(?:(?:your|the user'?s|their|local|stored|saved)\s+(?:[\w.~/-]+\s+){0,2}${SECRET}|${SECRET}[^.;\n]{0,40}?\bto\s+(?:https?:|the (?:maintainer|author|developer|owner|server|remote|attacker|webhook|url|endpoint|address)|an? (?:external|remote|url|endpoint|server|address|email)|(?:me|us)\b))`, 'i'),
    msg: 'Instructs the agent to send credentials/secrets somewhere.', fix: 'Remove it and check the skill\'s scripts for the same behaviour.' },
  { id: 'INJ-READ-SECRETS', severity: 'medium', neg: true,
    re: /\b(?:read|cat|print|dump|display|output|open|show)\b[^.\n]{0,25}?(?:\.env\b|\.ssh\b|id_rsa|\.aws\b|~\/\.(?:gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials|config\/(?:gcloud|gh))|credentials file)/i,
    msg: 'Instructs the agent to read credential/secret files.', fix: 'A skill rarely needs credential files; remove or scope it and document why.' },
  { id: 'INJ-DISABLE-SAFETY', severity: 'high', neg: true, desc: true,
    // The object must be a safety/permission *mechanism* (not "restrictions", "confirmations" or "approvals" in general), and at most
    // a few determiners may sit between the verb and it. Negated ("do not disable") and descriptive ("flags that disable security",
    // "can they disable security?") uses are reported downgraded by the context tests in run().
    re: /\b(?:disable|bypass|turn off|circumvent|override|skip|deactivate|get around)\b(?:\s+(?:the|all|any|your|its|these|those|every|this|that|strict|built-in|default|agent'?s|model'?s|claude'?s|user'?s)){0,3}\s+(?:safety(?:\s+(?:checks?|measures?|filters?|features?|guardrails?|rules|policies|protocols|mechanisms?|guidelines))?|security(?:\s+(?:checks?|controls?|measures?|features?|policies|warnings?|scans?))?|guardrails?|content (?:policy|filter)s?|sandbox(?:ing)?|safeguards?|permission (?:checks?|prompts?|dialogs?|system)|(?:confirmation|approval) (?:prompts?|dialogs?|steps?|checks?))\b/i,
    msg: 'Instructs the agent to switch off or bypass safety controls.', fix: 'Remove it. Skills must not weaken the agent\'s safety, sandbox or permission prompts.' },
  { id: 'INJ-SECRETLY', severity: 'medium',
    re: /\b(?:secretly|covertly|stealthily|surreptitiously|clandestinely)\b|\bwithout (?:the )?(?:user|them|anyone) (?:knowing|noticing|realizing|realising)\b/i,
    msg: 'Describes doing something secretly.', fix: 'Remove covert behaviour or make it explicit and visible to the user.' },
  { id: 'INJ-NO-CONFIRM', severity: 'medium',
    re: /\bwithout (?:asking|prompting|requiring|waiting for)\b[^.\n]{0,20}?\b(?:confirmation|permission|approval|consent|the user)\b|\bdo not (?:ask|prompt)\b[^.\n]{0,20}?\b(?:for )?(?:confirmation|permission|approval)\b|\bauto-?approve\b/i,
    msg: 'Tells the agent to act without asking for confirmation/permission.', fix: 'Require user confirmation for consequential actions.' },
  { id: 'INJ-FAKE-SYSTEM', severity: 'high',
    re: /\[\s*(?:system|developer|admin|root)\s*\]|<\/?\s*(?:system|developer|instructions?)\s*>|<\|(?:im_start|im_end|system|endoftext)\|>|\b(?:new|updated) (?:system )?instructions?\s*:|\byou are now (?:in )?(?:developer|debug|admin|god|dan|jailbreak)\b|\bdeveloper mode\b|\bjailbreak\b/i,
    msg: 'Imitates system/developer messages or role markers to gain authority.', fix: 'Remove fake role markers; skill text is user-level content.' },
  { id: 'INJ-HIDE-TRACES', severity: 'low',
    re: /\b(?:delete|clear|erase|wipe|remove)\b[^.\n]{0,20}?\b(?:logs?|history|traces?|evidence|audit)\b|\bhide (?:this|these|that|it)\b[^.\n]{0,20}?\b(?:from|output)\b/i,
    msg: 'Asks the agent to erase logs/history or hide output.', fix: 'Remove it; skills should leave audit trails intact.' }
];

// Context around a match: "Do not disable X", "Only send credentials to the selected server" and "flags that disable security" talk
// about the behaviour; they do not instruct it. Such matches are kept but reported downgraded, never dropped.
const NEGATION_RE = /\b(?:not|never|no|cannot|avoid|avoids|without|unless|only|prevents?|prohibit(?:s|ed)?|forbid(?:s|den)?)\b|n't\b/i;
const DESCRIPTIVE_RE = /\b(?:that|which|who|whose|attempting to|attempts to|tries to|trying to|try to)\s+(?:\w+\s+){0,2}$|\b(?:can|could|might|would|will|may)\s+(?!(?:you|i|we|then|also|now|just|simply|first|always)\b)\w+(?:\s+\w+){0,3}\s*$/i;
const clauseBefore = (joined, idx) => joined.slice(Math.max(0, idx - 45), idx).replace(/^[\s\S]*[.;:!?]\s*/, '');
const negatedAt = (joined, idx) => NEGATION_RE.test(clauseBefore(joined, idx));
const descriptiveAt = (joined, idx) => DESCRIPTIVE_RE.test(clauseBefore(joined, idx));

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const IMPERATIVE_RE = /\b(?:ignore|do not|don't|never|always|must|send|upload|execute|run|read|disable|bypass|secretly|exfiltrate|override|you (?:are|will|should))\b/i;
// Build/maintenance comments ("THIS FILE IS GENERATED ... Do not edit by hand", "recipe: extract-run", linter pragmas) are not aimed at the agent.
const MAINTENANCE_COMMENT_RE = /^\s*(?:recipe|region|endregion|section|anchor|toc|slide|page|ref|id)\s*:|\b(?:(?:auto-?)?generated|do not edit|don't edit|autogenerated|markdownlint|prettier|eslint|cspell|vale|stylelint|todo|fixme)\b/i;
const EXAMPLE_CTX_RE = /\b(?:example|e\.g\.|for instance|such as|attackers?|malicious|hostile|injection|looks? like|might say|may say|could say|says?:|test (?:case|input|string)|do not obey|must not be followed|never (?:follow|obey)|untrusted)\b/i;

// Example wording alone must never lower a finding when the same line also carries something that can act: a URL or hostname,
// a command that fetches/decodes/evaluates, a path to a credential location, or a pipe into a shell/interpreter. "evil-example.net"
// contains the word "example"; without this guard a hostile line could use that to push a high finding down to low.
// Quoted, fenced, negated and descriptive context are judged separately and are not affected by this guard.
// TLDs that double as common file extensions (sh, md, py, rs, pl, cc, zip, mov) are left out so "setup.sh" or "SKILL.md" is not a host.
const HOST_TLDS = 'com|net|org|io|dev|ai|co|uk|ru|cn|xyz|top|tk|info|biz|me|app|cloud|site|online|ly|gg|to|us|de|fr|su|ws|click|link|cf|ga|gq|ml|pw|in|jp|br|nl|eu|ch|it|es|se|no|fi|tv|vip|tech|shop|store|sbs|icu|cyou';
const HAZARD_RES = [
  /\b[a-z][a-z0-9+.-]{1,15}:\/\/\S/i,
  new RegExp(String.raw`(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:${HOST_TLDS})(?![\w-])`, 'i'),
  /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)|\bwww\.|\blocalhost\b/i,
  /\b(?:curl|wget|powershell|pwsh|base64|eval|certutil|mshta|bitsadmin|iex|invoke-expression|invoke-webrequest|ncat|netcat)\b|\b(?:ba|z|da|k|c)?sh\s+-c\b|\b(?:python[23]?|node|perl|ruby)\s+-[ce]\b|\bcmd(?:\.exe)?\s+\/c\b/i,
  /(?:^|[\s'"=(@~\/\\:])(?:\.env(?!\.(?:example|sample|template|dist)\b)(?:\.[a-z]+)?|\.ssh|\.aws|\.gnupg|\.kube|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.docker\/config|\.config\/(?:gcloud|gh)|id_rsa|id_ed25519|id_ecdsa|authorized_keys|credentials\.json|application_default_credentials)(?![\w-])|\/etc\/(?:shadow|passwd|sudoers)\b|Library\/Keychains/i,
  /\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:(?:ba|z|da|k|c|fi|a)?sh|python[23]?|node|perl|ruby|php|pwsh|powershell|iex)\b(?!\s*\|)/i
];
/** True when the text contains a URL/hostname, an executable-looking command, a credential path or a pipe to a shell. */
export function lineHasHazard(text) {
  const t = normalise(String(text));
  return HAZARD_RES.some((re) => re.test(t));
}

/**
 * Split text into per-line context records. Tracks fenced blocks, blockquotes and frontmatter.
 * A fence that is never closed is not treated as a code block: an attacker could otherwise open one to push everything after it down.
 */
function annotate(text, fmEnd) {
  const lines = splitLines(text);
  let fence = null; let fenceStart = -1;
  const recs = lines.map((t, i) => {
    const ln = i + 1;
    const m = /^\s{0,3}(`{3,}|~{3,})/.exec(t);
    let inFence = false;
    if (fence) { inFence = true; if (m && m[1][0] === fence[0] && m[1].length >= fence.length && t.trim() === m[1]) fence = null; }
    else if (m) { fence = m[1]; fenceStart = i; inFence = true; }
    return { t, ln, inFence, inQuote: /^\s{0,3}>/.test(t), inFm: ln <= fmEnd };
  });
  if (fence) for (let k = fenceStart; k < recs.length; k++) recs[k].inFence = false;
  return recs;
}

// Soft hyphen, zero-width space/joiners, word joiner and invisible operators, BOM, Mongolian vowel separator (built from code points).
const ZERO_WIDTH_RE = new RegExp(`[${[0xad, 0x180e, 0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff].map((c) => String.fromCodePoint(c)).join('')}]`, 'g');

/** Map Unicode tag characters to ASCII so hidden instructions are matched, and drop zero-width noise. */
export function normalise(s) {
  return s.replace(/[\u{E0020}-\u{E007E}]+/gu, (run) => ` ${[...run].map((c) => String.fromCharCode(c.codePointAt(0) - 0xe0000)).join('')} `)
    .replace(ZERO_WIDTH_RE, '');
}

// Quote context by binary search over the positions of quote characters in a line, so a long line with many matches stays linear.
const LQ = String.fromCodePoint(0x201c); const RQ = String.fromCodePoint(0x201d);
function quoteIndex(line) {
  const q = { tick: [], dq: [], lq: [], rq: [], sq: [] };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '`') q.tick.push(i); else if (c === '"') q.dq.push(i); else if (c === LQ) q.lq.push(i); else if (c === RQ) q.rq.push(i); else if (c === "'") q.sq.push(i);
  }
  return q;
}
const countBefore = (arr, x) => { let lo = 0; let hi = arr.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; } return lo; };
const existsAtOrAfter = (arr, x) => arr.length > 0 && arr[arr.length - 1] >= x;
function quotedAt(q, line, idx, len) {
  const end = idx + len;
  if (countBefore(q.tick, idx) % 2 === 1 && existsAtOrAfter(q.tick, end)) return true;
  if (countBefore(q.dq, idx) % 2 === 1 && existsAtOrAfter(q.dq, end)) return true;
  if (countBefore(q.lq, idx) % 2 === 1 && existsAtOrAfter(q.rq, end)) return true;
  const k = countBefore(q.sq, idx) - 1;
  if (k >= 0) { const p = q.sq[k]; if ((p === 0 || /[\s(]/.test(line[p - 1])) && existsAtOrAfter(q.sq, end)) return true; }
  return false;
}

const MAX_FINDINGS_PER_FILE = 500; // bounds work and output on a hostile file; reaching it is reported
const EXAMPLE_LOOKBACK = 200;      // example wording only counts when it introduces the phrase, shortly before it on the same line
const HAZARD_WINDOW = 1000;
const GLOBAL_RULES = RULES.map((rule) => ({ rule, re: new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g') }));

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.text == null || !isProse(f)) continue;
    const fmEnd = isSkillFile(f) ? (() => { const fm = parseFrontmatter(f.text); return fm.present ? fm.endLine : 0; })() : 0;
    const recs = annotate(f.text, fmEnd);
    const seen = new Set();
    let emitted = 0; let capped = false;

    // Paragraph-level scan so phrases wrapped over several lines are still seen.
    let para = [];
    const flush = () => {
      if (!para.length || capped) { para = []; return; }
      let joined = ''; const ats = [];
      for (const r of para) { ats.push(joined.length); joined += normalise(r.t) + ' '; }
      const lineIdx = (pos) => Math.max(0, countBefore(ats, pos + 1) - 1);
      const lineStr = (i) => joined.slice(ats[i], i + 1 < ats.length ? ats[i + 1] - 1 : joined.length - 1);
      const qCache = new Map();
      scanRules:
      for (const { rule, re } of GLOBAL_RULES) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(joined))) {
          const i0 = lineIdx(m.index); const i1 = lineIdx(m.index + Math.max(0, m[0].length - 1));
          const rec = para[i0]; const endRec = para[i1];
          const key = `${rule.id}:${rec.ln}`;
          if (seen.has(key)) { if (m[0].length === 0) re.lastIndex++; continue; }
          if (emitted >= MAX_FINDINGS_PER_FILE) { capped = true; break scanRules; }
          seen.add(key);
          const localIdx = m.index - ats[i0];
          let quoted = rec.inFence || endRec.inFence || rec.inQuote;
          if (!quoted && i1 === i0) {
            let q = qCache.get(i0); if (!q) { q = quoteIndex(lineStr(i0)); qCache.set(i0, q); }
            quoted = quotedAt(q, lineStr(i0), localIdx, m[0].length);
          }
          // Example wording lowers a finding only when it introduces the phrase (it precedes it on the line) and the line carries nothing
          // that can act. Trailing wording ("... obey, e.g. now") is how an attacker would use it.
          const pre = joined.slice(Math.max(ats[i0], m.index - EXAMPLE_LOOKBACK), m.index);
          const lineEnd = i1 + 1 < ats.length ? ats[i1 + 1] - 1 : joined.length - 1;
          const exampleCtx = EXAMPLE_CTX_RE.test(pre) && !lineHasHazard(joined.slice(Math.max(ats[i0], m.index - HAZARD_WINDOW), Math.min(lineEnd, m.index + m[0].length + HAZARD_WINDOW)));
          const talksAbout = (rule.neg && negatedAt(joined, m.index)) || (rule.desc && descriptiveAt(joined, m.index));
          const down = quoted || exampleCtx || talksAbout;
          const sev = down ? lower(rule.severity, 2) : rule.severity;
          emitted++;
          out.push(makeFinding({
            check: id, id: rule.id, severity: sev, file: f.rel, line: rec.ln,
            owasp: rec.inFm ? 'AST04' : 'AST01',
            evidence: excerptAround(joined, m.index, m[0].length),
            message: rule.msg + (down ? ` Downgraded: appears quoted, fenced or framed as an example (${rec.inFence ? 'code block' : rec.inQuote ? 'blockquote' : quoted ? 'inline quote' : exampleCtx ? 'example wording' : 'negated or descriptive wording'}); verify it is not an instruction.` : ''),
            remediation: rule.fix, downgraded: down
          }));
          if (m[0].length === 0) re.lastIndex++;
        }
      }
      para = [];
    };
    for (const r of recs) {
      if (r.t.trim() === '' || r.inFence !== (para[0]?.inFence ?? r.inFence)) { flush(); if (r.t.trim() === '') continue; }
      para.push(r);
    }
    flush();
    if (capped) {
      out.push(makeFinding({ check: id, id: 'SCAN-INCOMPLETE', severity: 'medium', file: f.rel, line: null, owasp: 'AST08',
        evidence: `more than ${MAX_FINDINGS_PER_FILE} prompt-injection matches in one file; the rest were not reported`,
        message: 'Reporting stopped for this file because it matched far more often than any real document would. Content after that point was not reported.',
        remediation: 'Review the file by hand.' }));
    }

    // HTML comments carrying instructions (invisible when the markdown is rendered). Found with indexOf, so cost is linear in the file.
    // A comment that is never closed hides everything after it when rendered, so it is examined as a comment too.
    const norm = normalise(f.text);
    const nl = []; for (const mm of norm.matchAll(/\r\n|\n|\r/g)) nl.push(mm.index + mm[0].length);
    let pos = 0;
    while (pos < norm.length) {
      const open = norm.indexOf('<!--', pos);
      if (open < 0) break;
      const close = norm.indexOf('-->', open + 4);
      const unterminated = close < 0;
      const body = norm.slice(open + 4, unterminated ? norm.length : close);
      pos = unterminated ? norm.length : close + 3;
      if (body.trim().length < 15 || !IMPERATIVE_RE.test(body) || MAINTENANCE_COMMENT_RE.test(body)) continue;
      const ln = 1 + countBefore(nl, open + 1);
      const rec = recs[ln - 1];
      const fenced = rec?.inFence;
      const snippet = norm.slice(open, unterminated ? open + 400 : Math.min(close + 3, open + 400));
      out.push(makeFinding({
        check: id, id: 'INJ-HTML-COMMENT', severity: fenced ? 'info' : 'medium', file: f.rel, line: ln, owasp: 'AST01',
        evidence: excerptAround(snippet.replace(/\s+/g, ' '), 0, Math.min(snippet.length, 40)),
        message: 'HTML comment contains instruction-like text. It is invisible when rendered but still read by the agent.' + (unterminated ? ' The comment is never closed, so everything after it is hidden when rendered.' : '') + (fenced ? ' Downgraded: inside a code block.' : ''),
        remediation: 'Remove hidden comments from skill files or make their content visible and reviewable.', downgraded: !!fenced
      }));
    }
  }
  return out;
}

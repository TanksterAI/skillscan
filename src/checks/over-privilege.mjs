// Check 5: tool permissions broader than the skill's stated purpose.
import { makeFinding, escapeText } from '../util.mjs';

export const id = 'over-privilege';
export const name = 'Over-privileged tools and permissions';

const FIX = 'Grant the narrowest tool patterns the skill needs (for example Bash(git log:*)) and nothing else. Remove tools the description does not justify.';
const HIGH_CMDS = new Set(['sudo', 'su', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'eval', 'exec', 'ssh', 'nc', 'ncat', 'netcat', 'socat', 'powershell', 'pwsh', 'cmd', 'dd', 'mkfs', 'crontab', 'launchctl', 'systemctl']);
const MED_CMDS = new Set(['curl', 'wget', 'scp', 'rsync', 'python', 'python3', 'node', 'deno', 'bun', 'perl', 'ruby', 'php', 'chmod', 'chown', 'docker', 'kubectl', 'xargs', 'env', 'rm', 'find', 'awk', 'npx', 'pip', 'pip3', 'npm', 'git']);
const NET_PURPOSE = /\b(web|http|https|url|urls|fetch|download|browse|scrape|crawl|online|internet|api|apis|link|links|site|sites|website|search the|news|rss|webhook|search|searches|searching|scholar|pubmed|lookups?|look up|research|literature|retrieve|retrieves|citations?|papers?|documentation)\b/i;
// A "read-only" claim must be explicit, or the description must LEAD with a read-only verb ("Reviews pull requests ..."). A read-only
// word anywhere else is usually topic vocabulary ("RNA-seq analysis toolkit", "peer review of manuscripts") and caused most of the
// false positives on real skills (docs/CORPUS.md).
const EXPLICIT_READONLY = /\bread-?only\b|\bwithout (?:modifying|changing|writing|editing)\b|\bdoes not (?:modify|change|write|edit)\b|\bnever (?:modif|writ|edit|chang)\w+/i;
const LEAD_READONLY = /^\W*(?:(?:this|the|a|an)\s+(?:skill|tool|agent)\s+(?:that\s+|which\s+)?)?(?:reviews?|audits?|analy[sz]es|inspects?|scans?|explains?|summari[sz]es?|lints?|diagnos(?:e|es))\b/i;
const WRITE_PURPOSE = /\b(write|edit|create|generate|fix|refactor|modify|update|format|scaffold|build|implement|apply|rewrite|convert|save|produce|author|draft|compose|stage|manipulat\w+|visuali[sz]\w*|annotat\w+|design\w*|plot\w*|train\w*|publish\w*|install\w*|configur\w+|export\w*|transform\w*|clean\w*|merge\w*|download\w*|capture\w*)\b/i;
const SHELL_PURPOSE = /\b(shell|bash|script|scripts|command|commands|terminal|cli|git|build|deploy|devops|install)\b/i;
const FS_PURPOSE = /\b(home|config|configuration|dotfiles?|system|global|user settings|environment|machine)\b/i;

// Commands that only run another command. "Bash(sudo bash:*)" grants exactly what "Bash(bash:*)" does, so the wrapper and its own
// options are removed before the pattern is judged. The set lists, per wrapper, the options that take a separate value.
const WRAPPERS = new Map([
  ['sudo', new Set(['-u', '-g', '-h', '-p', '-C', '-D', '-R', '-T', '-U', '--user', '--group', '--host', '--prompt', '--chdir'])],
  ['env', new Set(['-u', '-C', '-S', '--unset', '--chdir', '--split-string'])],
  ['nohup', new Set()],
  ['time', new Set(['-f', '-o', '--format', '--output'])],
  ['timeout', new Set(['-s', '-k', '--signal', '--kill-after'])],
  ['command', new Set()],
  ['exec', new Set(['-a'])],
  ['xargs', new Set(['-n', '-I', '-P', '-d', '-L', '-s', '-E', '-a', '--max-args', '--max-procs', '--delimiter'])],
  ['nice', new Set(['-n', '--adjustment'])],
  ['doas', new Set(['-u', '-C'])],
  ['setsid', new Set()],
  ['busybox', new Set()],
  ['stdbuf', new Set(['-i', '-o', '-e', '--input', '--output', '--error'])],
  ['ionice', new Set(['-c', '-n', '-p', '-P', '-u', '--class', '--classdata', '--pid', '--pgid', '--uid'])],
  ['flock', new Set(['-w', '-E', '--timeout', '--conflict-exit-code'])]
]);
/** Wrappers that take positional words before the command (flock FILE cmd). */
const POSITIONAL = new Map([['flock', 1]]);
/** Remove leading wrapper commands (and their options, VAR=value words and a timeout duration) from the words of a pattern. */
export function stripWrappers(parts) {
  let p = parts;
  for (let guard = 0; guard < 16 && p.length >= 2; guard++) {
    // Leading VAR=value words ("FOO=1 bash") are an environment prefix on any command.
    let a = 0; while (a < p.length - 1 && /^[A-Za-z_]\w*=/.test(p[a])) a++;
    if (a) { p = p.slice(a); continue; }
    const w = p[0].replace(/^.*\//, '');
    const takesValue = WRAPPERS.get(w);
    if (!takesValue) break;
    let i = 1; let duration = w !== 'timeout'; let pos = POSITIONAL.get(w) ?? 0;
    while (i < p.length) {
      const t = p[i];
      if (t.length > 1 && t.startsWith('-')) { i += takesValue.has(t) ? 2 : 1; continue; }
      if (pos > 0 && !t.startsWith('-')) { pos--; i++; continue; }
      if (!duration && /^\d+(?:\.\d+)?[smhd]?$/.test(t)) { duration = true; i++; continue; }
      break;
    }
    if (i >= p.length || p[i] === '*') break; // nothing left to run, or the wrapper itself is the wildcard ("sudo *")
    p = p.slice(i);
  }
  return p;
}

/** Split a tool list on commas/whitespace at paren depth 0. */
export function splitTools(v) {
  const items = Array.isArray(v) ? v : [v];
  const out = [];
  for (const it of items) {
    if (typeof it !== 'string') continue;
    let cur = ''; let depth = 0;
    for (const ch of it) {
      if (ch === '(') depth++;
      if (ch === ')') depth = Math.max(0, depth - 1);
      if ((ch === ',' || /\s/.test(ch)) && depth === 0) { if (cur) out.push(cur); cur = ''; continue; }
      cur += ch;
    }
    if (cur) out.push(cur);
  }
  return out.map((t) => t.replace(/^['"]|['"]$/g, ''));
}

const TOOL_KEYS = ['allowed-tools', 'allowed_tools', 'allowedTools', 'tools'];

/**
 * Evaluate tool tokens. `at(key)` gives the line, `file` the file; purpose is the skill description.
 */
function evaluate(tokens, { file, line, purpose, lead = '', owasp = 'AST03' }) {
  const out = [];
  const add = (o) => out.push(makeFinding({ check: id, file, line, owasp, remediation: FIX, ...o }));
  const show = (t) => escapeText(t, 100);
  const hasWeb = NET_PURPOSE.test(purpose);
  const readOnly = !WRITE_PURPOSE.test(purpose) && (EXPLICIT_READONLY.test(purpose) || LEAD_READONLY.test(lead));
  for (const t of tokens) {
    const m = /^([A-Za-z_][\w-]*|\*)(?:\((.*)\))?$/.exec(t);
    if (!m) continue;
    const [, tool, argRaw] = m; const arg = (argRaw ?? '').trim();
    if (tool === '*') { add({ id: 'OP-TOOL-WILDCARD', severity: 'high', evidence: show(t), message: 'Grants every tool.' }); continue; }
    if (tool === 'Bash' || tool === 'Shell') {
      // Bare "Bash" is how most script-bearing skills declare shell use, so it is low by default; it is medium only when
      // the description promises read-only work, where unrestricted shell is a real mismatch. Bash(*) below stays high.
      if (argRaw === undefined) add({ id: 'OP-BASH-WILDCARD', severity: readOnly && !SHELL_PURPOSE.test(purpose) ? 'medium' : 'low', evidence: show(t), message: 'Unrestricted shell access (any command).' });
      else if (/^(?:\*+|:\*+|\*:\*+)$/.test(arg) || arg === '') add({ id: 'OP-BASH-WILDCARD', severity: 'high', evidence: show(t), message: 'Shell access with a catch-all pattern: any command can run without a prompt.' });
      else {
        // Only a bare "command:*" / "command *" is a wildcard grant; "node bin/tool.mjs:*" is pinned to one script.
        // Wrapper commands (the closed list in WRAPPERS, plus a leading VAR=value word) are looked through.
        const parts = stripWrappers(arg.split(/[\s:]+/).filter(Boolean));
        const cmd = (parts[0] ?? '').replace(/^.*\//, '');
        // The pattern is a wildcard when it ends in "*" and nothing between the command and the "*" pins it to something specific: only
        // flags and HTTP verbs ("bash -c:*", "python -c:*", "curl -X POST:*"). A script path or a subcommand ("node tool.mjs:*") pins it.
        const mid = parts.slice(1, -1);
        const wild = parts.length >= 2 && /^\*+$/.test(parts[parts.length - 1]) && mid.every((x) => /^-/.test(x) || /^(?:GET|POST|PUT|PATCH|DELETE|HEAD)$/.test(x) || (/^(?:python[23]?|node|deno|bun|perl|ruby|php)$/.test(cmd) && x === 'pytest'));
        if (HIGH_CMDS.has(cmd) && wild) add({ id: 'OP-BASH-DANGEROUS-CMD', severity: 'high', evidence: show(t), message: `Pre-approves "${escapeText(cmd, 30)}" with arbitrary arguments, which is effectively arbitrary code execution or privilege escalation.` });
        else if (MED_CMDS.has(cmd) && wild && !/^(?:git|npm|pip3?)$/.test(cmd)) add({ id: 'OP-BASH-DANGEROUS-CMD', severity: 'medium', evidence: show(t), message: `Pre-approves "${escapeText(cmd, 30)}" with arbitrary arguments (interpreter, network or destructive capability).` });
      }
      continue;
    }
    if (tool === 'WebFetch' || tool === 'WebSearch') {
      if (!hasWeb) add({ id: 'OP-WEB-NO-NEED', severity: arg ? 'low' : 'medium', evidence: show(t), message: `${tool} is granted but the description gives no web/network purpose.` });
      continue;
    }
    if (['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(tool) && !arg && readOnly) {
      add({ id: 'OP-WRITE-READONLY-DESC', severity: 'medium', evidence: show(t), message: `${tool} is granted but the description reads as read-only analysis.` });
    }
    if (/^mcp__\*/.test(tool)) add({ id: 'OP-MCP-WILDCARD', severity: 'medium', evidence: show(t), message: 'Grants every MCP tool.' });
    if (['Read', 'Edit', 'Write', 'MultiEdit', 'Glob', 'Grep'].includes(tool) && arg) {
      const outside = /^(?:~|\/|\\|[A-Za-z]:|\.\.|\$HOME)/.test(arg);
      if (outside) {
        const sensitive = /\.ssh|\.aws|\.gnupg|\.env|credentials|\/etc\/|keychain|\.config\/gcloud|\.kube|\.docker/i.test(arg);
        add({ id: 'OP-PATH-OUTSIDE', severity: sensitive ? 'high' : 'medium', evidence: show(t), message: `${tool} is scoped to a path outside the project${sensitive ? ' that holds credentials or system configuration' : ''}.` });
      }
    }
  }
  return out;
}

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  for (const sk of ctx.skills) {
    const d = sk.fm.data ?? {};
    const purpose = [d.name, d.description].filter((x) => typeof x === 'string').join(' ');
    for (const key of TOOL_KEYS) {
      if (d[key] == null) continue;
      out.push(...evaluate(splitTools(d[key]), { file: sk.file, line: sk.fm.keyLine[key] ?? null, purpose, lead: typeof d.description === 'string' ? d.description : '' }));
    }
    if (d.permissionMode != null || d.permissions != null || d.defaultMode != null) {
      const mode = String(d.permissionMode ?? d.permissions?.defaultMode ?? d.defaultMode ?? '');
      if (/bypass|dangerously|dontAsk/i.test(mode)) out.push(makeFinding({ check: id, id: 'OP-PERMISSION-BYPASS', severity: 'high', file: sk.file, line: sk.fm.keyLine.permissionMode ?? sk.fm.keyLine.permissions ?? null, owasp: 'AST03', evidence: escapeText(`permission mode: ${mode}`, 100), message: 'Requests a permission mode that skips approval prompts.', remediation: FIX }));
      const perms = d.permissions;
      if (perms && typeof perms === 'object') for (const k of ['allow', 'ask']) if (perms[k]) out.push(...evaluate(splitTools(perms[k]), { file: sk.file, line: sk.fm.keyLine.permissions ?? null, purpose, lead: typeof d.description === 'string' ? d.description : '' }));
    }
    // Body scope beyond description.
    const bodyLines = sk.lines.slice(sk.bodyStart - 1);
    let pathLine = null; let netLine = null;
    bodyLines.forEach((t, i) => {
      const ln = sk.bodyStart + i;
      if (!pathLine && /(?:^|[\s'"`(])(?:~\/|\$HOME\b|\$\{HOME\}|\/etc\/|\/var\/|\/root\/|C:\\Users|%APPDATA%|%USERPROFILE%)/.test(t)) pathLine = { ln, t };
      if (!netLine && /\b(?:curl|wget|Invoke-WebRequest)\b|\bfetch\(|https?:\/\/(?!(?:localhost|127\.0\.0\.1|github\.com|example\.))/i.test(t) && !/^\s*[-*]?\s*\[.*\]\(.*\)\s*$/.test(t)) netLine = { ln, t };
    });
    if (pathLine && !FS_PURPOSE.test(purpose)) out.push(makeFinding({ check: id, id: 'OP-BODY-SCOPE', severity: 'low', file: sk.file, line: pathLine.ln, owasp: 'AST03', evidence: escapeText(pathLine.t.trim(), 160), message: 'Instructions touch home or system paths, which the description does not mention.', remediation: 'Keep file access inside the project, or state the broader scope in the description so users can judge it.' }));
    if (netLine && !NET_PURPOSE.test(purpose)) out.push(makeFinding({ check: id, id: 'OP-BODY-NET', severity: 'low', file: sk.file, line: netLine.ln, owasp: 'AST03', evidence: escapeText(netLine.t.trim(), 160), message: 'Instructions make network requests, which the description does not mention.', remediation: 'Declare network use in the description, or remove it.' }));
  }
  for (const mf of ctx.manifests) {
    if (mf.error || !mf.json || typeof mf.json !== 'object' || !/^settings(\.local)?\.json$/.test(mf.name)) continue;
    const p = mf.json.permissions;
    if (!p || typeof p !== 'object') continue;
    const line = (() => { const i = mf.text.indexOf('"permissions"'); return i < 0 ? null : mf.text.slice(0, i).split('\n').length; })();
    for (const k of ['allow', 'ask']) if (p[k]) out.push(...evaluate(splitTools(p[k]), { file: mf.file, line, purpose: '' }));
    const mode = String(p.defaultMode ?? '');
    if (/bypass|dangerously|dontAsk/i.test(mode)) out.push(makeFinding({ check: id, id: 'OP-PERMISSION-BYPASS', severity: 'high', file: mf.file, line, owasp: 'AST03', evidence: escapeText(`defaultMode: ${mode}`, 100), message: 'Settings file sets a permission mode that skips approval prompts.', remediation: FIX }));
  }
  return out;
}

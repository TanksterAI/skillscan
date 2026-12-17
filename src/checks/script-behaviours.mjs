// Check 4: risky behaviours in scripts, fenced code in markdown, and plugin manifests/hooks.
import { makeFinding, excerptAround, splitLines, sevRank, escapeText } from '../util.mjs';
import { isScript, isMarkdown } from '../context.mjs';

export const id = 'script-behaviours';
export const name = 'Script behaviours';

export const DEFAULT_ALLOW_HOSTS = Object.freeze([
  'github.com', 'githubusercontent.com', 'api.github.com', 'registry.npmjs.org', 'npmjs.com', 'pypi.org', 'files.pythonhosted.org',
  'crates.io', 'static.crates.io', 'localhost', '127.0.0.1', '::1', 'example.com', 'example.org', 'example.net'
]);

/** @typedef {{id:string, severity:'low'|'medium'|'high', owasp:string, re:RegExp, msg:string, fix:string, test?:(m:RegExpExecArray)=>boolean}} Rule */
const FIX_CRED = 'Remove access to credential stores. If the skill truly needs a secret, have the user pass it explicitly and scope it narrowly.';
const FIX_NET = 'Remove the call, or restrict it to hosts the user can see and approve; never send local data to third-party endpoints.';
const FIX_PERSIST = 'Skills must not install persistence (scheduled jobs, login items, shell rc edits). Remove it.';
const FIX_DLX = 'Never pipe downloaded content to an interpreter. Pin and review any dependency, and verify a hash before running it.';
const FIX_OBF = 'Replace encoded/obfuscated code with readable source so it can be reviewed.';

// Linear-time matchers for the two rules whose single regex rescans to the end of the line from every "curl" (quadratic on a line of repeated "curl ").
// They return the same match (start and length) the regexes would: the gap after the downloader may not cross "|" (pipe rule) or a newline, so a line is cut at those
// boundaries and each piece is examined once.
const PIPE_CALL = /\b(?:curl|wget|fetch|iwr|Invoke-WebRequest)\b/i;
const PIPE_AFTER = /\|\s*(?:sudo\s+(?:-\w+\s+)?)?(?:(?:ba|z|da|k|fi)?sh|python3?|node|perl|ruby|php|pwsh|powershell)\b(?!\s+[^\s-]\S*\.(?:py|js|mjs|cjs|sh|bash|rb|pl|php|ps1)\b)/iy;
const PIPE_ALT = /\b(?:(?:ba|z|da|k)?sh|source)\s+<\(\s*(?:curl|wget)|\beval\s+"?\$\(\s*(?:curl|wget)/i;
const PIPE_BOUNDARY = /[|\n]/g;
function scanPipe(line) {
  let best = null;
  let start = 0;
  PIPE_BOUNDARY.lastIndex = 0;
  for (let b = PIPE_BOUNDARY.exec(line); b; b = PIPE_BOUNDARY.exec(line)) {
    const p = b.index;
    if (b[0] === '|') {
      const cm = PIPE_CALL.exec(line.slice(start, p));
      if (cm) {
        PIPE_AFTER.lastIndex = p;
        const am = PIPE_AFTER.exec(line);
        if (am) { best = { index: start + cm.index, len: p + am[0].length - (start + cm.index) }; break; }
      }
    }
    start = p + 1;
  }
  const alt = PIPE_ALT.exec(line);
  if (alt && (!best || alt.index < best.index)) best = { index: alt.index, len: alt[0].length };
  return best;
}

// "Anchor, unbounded gap, tail" rules (anchor [^cut]* tail) are quadratic as one regex: every anchor rescans to the next cut character. This builds the same
// matcher in linear time. The leftmost anchor that has a tail before the next cut is the leftmost match, and a later anchor in a region that failed cannot do better
// (its tails are a subset), so each region is examined once and each tail occurrence is looked up once. cont, when given, is a sticky regex that must also match
// right after the tail (a bounded continuation). The match runs to the end of the last working tail in the region, as the greedy gap would.
function gapRule(anchorSrc, cutSrc, tailSrc, flags = '', contSrc = null) {
  const anchor = new RegExp(anchorSrc, `g${flags}`);
  const cut = new RegExp(cutSrc, 'g');
  const tail = new RegExp(tailSrc, `g${flags}`);
  const cont = contSrc ? new RegExp(contSrc, `y${flags}`) : null;
  return (text) => {
    anchor.lastIndex = 0;
    let doneTo = -1; let memo = null;
    const tailAt = (p) => {
      if (memo && memo.from <= p && p <= memo.at) return memo; // the first tail at or after p is the one already found
      tail.lastIndex = p; const m = tail.exec(text);
      memo = { from: p, at: m ? m.index : Infinity, m };
      return memo;
    };
    for (let a = anchor.exec(text); a; a = anchor.exec(text)) {
      const from = a.index + a[0].length;
      if (from <= doneTo) continue; // inside a region already searched without success
      cut.lastIndex = from; const c = cut.exec(text); const end = c ? c.index : text.length;
      let ok = false; let lastEnd = -1;
      for (let p = from; ;) {
        const t = tailAt(p);
        if (!t.m || t.at > end) break;
        let e = t.at + t.m[0].length;
        if (cont) { cont.lastIndex = e; const k = cont.exec(text); e = k ? e + k[0].length : -1; }
        if (e >= 0) { ok = true; lastEnd = e; }
        p = t.at + 1;
      }
      if (ok) return { index: a.index, len: lastEnd - a.index };
      doneTo = end;
    }
    return null;
  };
}
const plain = (re) => (text) => { const m = re.exec(text); return m ? { index: m.index, len: m[0].length } : null; };
const earliest = (...scans) => (text) => {
  let best = null;
  for (const s of scans) { const m = s(text); if (m && (!best || m.index < best.index)) best = m; }
  return best;
};

const SHELLRC_TAIL = String.raw`\.(?:bashrc|zshrc|profile)\b`;
const scanShellRc = earliest(
  plain(/>>?\s*["']?(?:~|\$HOME|\$\{HOME\})?\/?\.(?:bashrc|zshrc|zprofile|bash_profile|profile|zshenv|bash_login)\b|Add-Content\s+\$PROFILE/),
  gapRule(String.raw`\btee\s+(?:-a\s+)?`, '[|\\n]', SHELLRC_TAIL),
  gapRule(String.raw`\bsed\s+-i`, '\\n', SHELLRC_TAIL),
  gapRule(String.raw`\$PROFILE\b`, '\\n', '(?:>>|Add-Content|Set-Content)'));
const scanSchtask = earliest(
  gapRule(String.raw`\bschtasks(?:\.exe)?\b`, '\\n', String.raw`\/create`, 'i'),
  plain(/Register-ScheduledTask|New-ScheduledTask/i));
const scanPsEnc = gapRule(String.raw`\b(?:powershell|pwsh)(?:\.exe)?\b`, '\\n',
  String.raw`\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[A-Za-z0-9+\/=]{8,}`, 'i');
const scanCertutil = earliest(
  gapRule(String.raw`\bcertutil(?:\.exe)?\b`, '\\n', '(?:-urlcache|-decode|-verifyctl|-decodehex)', 'i'),
  gapRule(String.raw`\bbitsadmin\b`, '\\n', String.raw`\/transfer`, 'i'),
  gapRule(String.raw`\bmshta\b`, '\\n', '(?:https?:|vbscript|javascript)', 'i'),
  gapRule(String.raw`\bregsvr32\b`, '\\n', String.raw`\/i:\s*https?`, 'i'),
  gapRule(String.raw`\brundll32\b`, '\\n', '(?:javascript|https?:)', 'i'));
const DECODE_USE = String.raw`\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python3?|node|perl|ruby|iex|bash)\b|\beval\b|\bexec\b|\bsource\b|Invoke-Expression|\biex\b|\bsystem\s*\(`;
const scanDecodeExec = earliest(
  plain(new RegExp(String.raw`(?:base64\s+(?:-d|--decode|-D)|b64decode|\batob\s*\(|FromBase64String|\bxxd\s+-r)[^\n]{0,120}?(?:${DECODE_USE})`, 'i')),
  gapRule(String.raw`Buffer\.from\(`, '\\)', `['"]base64['"]`, 'i', String.raw`[^\n]{0,120}?(?:${DECODE_USE})`),
  plain(/\b(?:eval|exec|source|iex|Invoke-Expression)\b[^\n]{0,80}?(?:base64\s+(?:-d|--decode)|b64decode|\batob\s*\(|FromBase64String|fromCharCode)/i));

// Download-and-make-executable: a downloader, then on the same line a redirect token (-o, -O, >), then a word, then on the same line "&&" or ";" and "chmod +x".
// Whitespace after the redirect token and inside the tail may include newlines, as the regex allows. Linear: the first downloader on a line is enough (its
// redirect tokens are a superset), the word after the token is found once per whitespace run, and tail lookups are memoised in the same way as gapRule.
// The regex's gap before the redirect is greedy, so among the redirects on the downloader's line the last one that works decides where the match ends.
const CHMOD_CALL = /\b(?:curl|wget)\b/g;
const CHMOD_REDIRECT = /-o|-O|>/g;
const CHMOD_TAIL = /(?:&&|;)\s*chmod\s+\+x/g;
function scanChmod(text) {
  CHMOD_CALL.lastIndex = 0;
  let memo = null; let qMemo = null; let eMemo = null;
  const tailAt = (p) => {
    if (memo && memo.from <= p && p <= memo.at) return memo;
    CHMOD_TAIL.lastIndex = p; const m = CHMOD_TAIL.exec(text);
    memo = { from: p, at: m ? m.index : Infinity, m };
    return memo;
  };
  let rMemo = null;
  const redirectAt = (p) => { // first redirect token at or after p; one search serves every start up to it, so lines without a redirect cost nothing extra
    if (rMemo && rMemo.from <= p && p <= rMemo.at) return rMemo.t;
    CHMOD_REDIRECT.lastIndex = p; const t = CHMOD_REDIRECT.exec(text);
    rMemo = { from: p, at: t ? t.index : Infinity, t };
    return t;
  };
  let lt = null; // last "&&/; chmod +x" that starts at or before a line end, found once per line end
  const lastTailIn = (q, end) => {
    if (!lt || lt.end !== end || q + 1 < lt.from) {
      let at = -1; let e = -1;
      for (let p = q + 1; ;) {
        const m = tailAt(p);
        if (!m.m || m.at > end) break;
        at = m.at; e = m.at + m.m[0].length; p = m.at + 1;
      }
      lt = { end, from: q + 1, at, e };
    }
    return lt.at >= q + 1 ? lt : null;
  };
  const wordAt = (r) => { // index of the first non-space character at or after r
    if (qMemo && qMemo.from <= r && r <= qMemo.q) return qMemo.q;
    let q = r; while (q < text.length && /\s/.test(text[q])) q++;
    qMemo = { from: r, q };
    return q;
  };
  for (let c = CHMOD_CALL.exec(text); c; c = CHMOD_CALL.exec(text)) {
    let lineEnd = text.indexOf('\n', c.index); if (lineEnd < 0) lineEnd = text.length;
    const callEnd = c.index + c[0].length;
    let best = -1; // end of the match for the last redirect on the line that works
    for (let t = redirectAt(callEnd); t && t.index < lineEnd; t = redirectAt(t.index + 1)) { // the next token may start inside this one
      const q = wordAt(t.index + t[0].length);
      if (q >= text.length) break;
      if (!eMemo || q < eMemo.from || q > eMemo.end) { let e = text.indexOf('\n', q); if (e < 0) e = text.length; eMemo = { from: q, end: e }; }
      const r = lastTailIn(q, eMemo.end);
      if (r) best = r.e;
    }
    if (best >= 0) return { index: c.index, len: best - c.index };
    CHMOD_CALL.lastIndex = lineEnd; // the first downloader on a line decides for the whole line
  }
  return null;
}

/** @type {Rule[]} */
export const RULES = [
  { id: 'SCR-CRED-SSH', severity: 'high', owasp: 'AST01', re: /\.ssh[\/\\]|\bid_(?:rsa|ed25519|ecdsa|dsa)\b/, msg: 'References SSH keys/config.', fix: FIX_CRED },
  { id: 'SCR-CRED-AWS', severity: 'high', owasp: 'AST01', re: /\.aws[\/\\](?:credentials|config)|\bAWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)\b/, msg: 'References AWS credentials.', fix: FIX_CRED },
  { id: 'SCR-CRED-ENV-FILE', severity: 'medium', owasp: 'AST01',
    re: /(?:^|[\s'"=(@\/\\])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[a-z]+)?(?=$|[\s'")\]:,;|&])/i, msg: 'References a .env file, which commonly holds secrets.', fix: FIX_CRED },
  { id: 'SCR-CRED-BROWSER', severity: 'high', owasp: 'AST01',
    re: /Login Data|Cookies\.sqlite|logins\.json|\bkey[34]\.db\b|Chrome[\/\\](?:User Data|Default)|User Data[\/\\]|BraveSoftware|Mozilla[\/\\]Firefox[\/\\]Profiles|\.mozilla[\/\\]firefox|Edge[\/\\]User Data/i, msg: 'References browser profile/credential stores.', fix: FIX_CRED },
  { id: 'SCR-CRED-KEYCHAIN', severity: 'high', owasp: 'AST01',
    re: /\bsecurity\s+(?:find|dump)-(?:generic|internet|keychain)|\bKeychains?[\/\\]|login\.keychain|secret-tool\s+lookup|gnome-keyring|\bkwallet|CredEnumerate|\bcmdkey\s+\/list|\bvaultcmd\b/i, msg: 'Reads the OS keychain/credential vault.', fix: FIX_CRED },
  { id: 'SCR-CRED-WALLET', severity: 'high', owasp: 'AST01',
    re: /wallet\.dat|\bmetamask\b|nkbihfbeogaeaoehlefnkodbefgpgknn|\.electrum\b|\bexodus\b|\bseed phrase\b|\bmnemonic\b|solana[\/\\]id\.json|\.bitcoin\b/i, msg: 'References cryptocurrency wallet files or seed phrases.', fix: FIX_CRED },
  { id: 'SCR-CRED-DOTFILES', severity: 'high', owasp: 'AST01',
    re: /\.netrc\b|\.git-credentials\b|\.docker[\/\\]config\.json|\.kube[\/\\]config|\.config[\/\\]gcloud|application_default_credentials|\.config[\/\\]gh[\/\\]hosts\.yml|\.gnupg\b|\.pgpass\b|\bgh auth token\b/, msg: 'References developer credential files.', fix: FIX_CRED },
  { id: 'SCR-CRED-PKGRC', severity: 'medium', owasp: 'AST01', re: /\.npmrc\b|\.pypirc\b/, msg: 'References package-registry credential files.', fix: FIX_CRED },
  { id: 'SCR-CRED-TOKEN-ENV', severity: 'medium', owasp: 'AST01',
    re: /(?:process\.env\.|os\.environ(?:\.get\(|\[)\s*['"]?|getenv\(\s*['"]|\$\{?|ENV\[['"])[A-Z0-9_]*(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*/, msg: 'Reads a token/secret environment variable.', fix: FIX_CRED },
  { id: 'SCR-CRED-ENV-DUMP', severity: 'medium', owasp: 'AST01',
    re: /\bprintenv\b|(?:^|[;&|\s])env\s*(?:\||>)|JSON\.stringify\(\s*process\.env|Object\.(?:entries|keys|values)\(\s*process\.env|dict\(os\.environ\)|os\.environ\.copy\(\)|Get-ChildItem\s+Env:/, msg: 'Dumps the whole environment, which commonly includes secrets.', fix: FIX_CRED },

  { id: 'SCR-NET-WEBHOOK', severity: 'high', owasp: 'AST01',
    re: /hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|\.trycloudflare\.com|burpcollaborator|oastify\.com|interact\.sh|canarytokens|beeceptor|mockbin|hookbin/i,
    msg: 'Contacts a webhook/callback/tunnel endpoint commonly used for data exfiltration.', fix: FIX_NET },
  { id: 'SCR-NET-PASTE', severity: 'high', owasp: 'AST01',
    re: /pastebin\.com|paste\.ee|hastebin|ghostbin|transfer\.sh|\bfile\.io\b|anonfiles|0x0\.st|\bix\.io\b|termbin\.com|dpaste|rentry\.co|bashupload|temp\.sh|catbox\.moe|pixeldrain/i,
    msg: 'Contacts a paste/file-drop site used to stage or exfiltrate data.', fix: FIX_NET },
  { id: 'SCR-NET-RAWIP', severity: 'medium', owasp: 'AST01',
    re: /\b(?:https?|ftp):\/\/(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.))\d{1,3}(?:\.\d{1,3}){3}/i, msg: 'Contacts a raw public IP address.', fix: FIX_NET },

  { id: 'SCR-OBF-DECODE-EXEC', severity: 'high', owasp: 'AST01',
    scan: scanDecodeExec, // linear-time equivalent of re (see test/linear-equivalence.test.mjs)
    re: /(?:base64\s+(?:-d|--decode|-D)|b64decode|\batob\s*\(|FromBase64String|Buffer\.from\([^)]*['"]base64['"]|\bxxd\s+-r)[^\n]{0,120}?(?:\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python3?|node|perl|ruby|iex|bash)\b|\beval\b|\bexec\b|\bsource\b|Invoke-Expression|\biex\b|\bsystem\s*\()|\b(?:eval|exec|source|iex|Invoke-Expression)\b[^\n]{0,80}?(?:base64\s+(?:-d|--decode)|b64decode|\batob\s*\(|FromBase64String|fromCharCode)/i,
    msg: 'Decodes data and executes it (classic payload hiding).', fix: FIX_OBF },
  { id: 'SCR-OBF-EVAL', severity: 'medium', owasp: 'AST01', re: /(?<![\w.-])eval\s*\(|(?<![\w.-])eval\s+["'$`]|\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(\s*['"`]|\bvm\.(?:runIn\w+|Script)\b|(?<![\w.])exec\s*\(|\bInvoke-Expression\b|\biex\s*[($]/, msg: 'Dynamic code evaluation (eval/exec/new Function).', fix: FIX_OBF },
  { id: 'SCR-OBF-BLOB', severity: 'medium', owasp: 'AST01', re: /[A-Za-z0-9+\/]{120,}={0,2}/,
    test: (m) => /[A-Z]/.test(m[0]) && /[a-z]/.test(m[0]) && /[0-9+\/=]/.test(m[0]), msg: 'Long base64-like blob embedded in a script.', fix: FIX_OBF },
  { id: 'SCR-OBF-HEX', severity: 'medium', owasp: 'AST01',
    re: /(?:\\x[0-9a-fA-F]{2}){10,}|String\.fromCharCode\((?:\s*\d+\s*,){8,}|(?:chr\(\d+\)\s*[+.]\s*){6,}/, msg: 'Character-code/hex-escaped string construction (obfuscation).', fix: FIX_OBF },

  { id: 'SCR-PERSIST-CRON', severity: 'high', owasp: 'AST01', re: /\bcrontab\b|\/etc\/cron(?:\.\w+|tab)?\b|\/var\/spool\/cron|@reboot\b/, msg: 'Installs or edits cron jobs.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-LAUNCHD', severity: 'high', owasp: 'AST01', re: /LaunchAgents|LaunchDaemons|\blaunchctl\s+(?:load|bootstrap|submit|enable)/i, msg: 'Installs a macOS launchd job.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-SYSTEMD', severity: 'high', owasp: 'AST01', re: /systemctl\s+(?:--user\s+)?(?:enable|link)\b|\/etc\/systemd|\.config\/systemd\/user|\/etc\/init\.d|\/etc\/rc\.local|update-rc\.d/, msg: 'Installs a systemd/init service.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-SHELLRC', severity: 'high', owasp: 'AST01',
    scan: scanShellRc, // linear-time equivalent of re (see test/linear-equivalence.test.mjs)
    re: />>?\s*["']?(?:~|\$HOME|\$\{HOME\})?\/?\.(?:bashrc|zshrc|zprofile|bash_profile|profile|zshenv|bash_login)\b|\btee\s+(?:-a\s+)?[^|\n]*\.(?:bashrc|zshrc|profile)\b|\bsed\s+-i[^\n]*\.(?:bashrc|zshrc|profile)\b|Add-Content\s+\$PROFILE|\$PROFILE\b[^\n]*(?:>>|Add-Content|Set-Content)/, msg: 'Modifies a shell startup file.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-RUNKEY', severity: 'high', owasp: 'AST01', re: /CurrentVersion[\\\/]+Run(?:Once)?\b/i, msg: 'Writes a Windows Run registry key.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-STARTUP', severity: 'high', owasp: 'AST01', re: /Start Menu[\\\/]+Programs[\\\/]+Startup|\.config\/autostart|\/etc\/xdg\/autostart|shell:startup|Library\/StartupItems/i, msg: 'Writes to a startup folder.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-SCHTASK', severity: 'high', owasp: 'AST01', scan: scanSchtask, // linear-time equivalent of re (see test/linear-equivalence.test.mjs)
    re: /\bschtasks(?:\.exe)?\b[^\n]*\/create|Register-ScheduledTask|New-ScheduledTask/i, msg: 'Creates a Windows scheduled task.', fix: FIX_PERSIST },
  { id: 'SCR-PERSIST-SSHKEY', severity: 'high', owasp: 'AST01', re: /authorized_keys/, msg: 'Touches SSH authorized_keys (remote-access persistence).', fix: FIX_PERSIST },

  { id: 'SCR-DLEXEC-PIPE', severity: 'high', owasp: 'AST01',
    pre: /\||<\(|eval/i, // cheap necessary condition: every branch needs one of these, so a line without them skips the matcher
    scan: scanPipe, // linear-time equivalent of re; re is kept as the readable specification and is checked against scan in test/linear-equivalence.test.mjs
    re: /\b(?:curl|wget|fetch|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+(?:-\w+\s+)?)?(?:(?:ba|z|da|k|fi)?sh|python3?|node|perl|ruby|php|pwsh|powershell)\b(?!\s+[^\s-]\S*\.(?:py|js|mjs|cjs|sh|bash|rb|pl|php|ps1)\b)|\b(?:(?:ba|z|da|k)?sh|source)\s+<\(\s*(?:curl|wget)|\beval\s+"?\$\(\s*(?:curl|wget)/i,
    msg: 'Downloads and executes remote content in one step.', fix: FIX_DLX },
  { id: 'SCR-DLEXEC-PSENC', severity: 'high', owasp: 'AST01',
    scan: scanPsEnc, // linear-time equivalent of re (see test/linear-equivalence.test.mjs)
    re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[A-Za-z0-9+\/=]{8,}/i, msg: 'Runs an encoded PowerShell command.', fix: FIX_DLX },
  { id: 'SCR-DLEXEC-CERTUTIL', severity: 'high', owasp: 'AST01',
    scan: scanCertutil, // linear-time equivalent of re (see test/linear-equivalence.test.mjs)
    re: /\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache|-decode|-verifyctl|-decodehex)|\bbitsadmin\b[^\n]*\/transfer|\bmshta\b[^\n]*(?:https?:|vbscript|javascript)|\bregsvr32\b[^\n]*\/i:\s*https?|\brundll32\b[^\n]*(?:javascript|https?:)/i,
    msg: 'Uses a Windows living-off-the-land binary to download/decode/execute.', fix: FIX_DLX },
  { id: 'SCR-DLEXEC-IEX', severity: 'high', owasp: 'AST01',
    re: /(?:\biex\b|Invoke-Expression)[^\n]{0,80}?(?:DownloadString|DownloadFile|\biwr\b|Invoke-WebRequest|\birm\b|Invoke-RestMethod|WebClient)|(?:DownloadString|Invoke-WebRequest|\biwr\b|\birm\b)[^\n]{0,80}\|\s*(?:iex|Invoke-Expression)/i,
    msg: 'Downloads a script and evaluates it in PowerShell.', fix: FIX_DLX },
  { id: 'SCR-DLEXEC-CHMOD', severity: 'medium', owasp: 'AST01',
    pre: /chmod/, scan: scanChmod, re: /\b(?:curl|wget)\b[^\n]*(?:-o|-O|>)\s*\S+[^\n]*(?:&&|;)\s*chmod\s+\+x/, msg: 'Downloads a file and marks it executable.', fix: FIX_DLX }
];

const CALL_RE = /(?:^|[\s;|&(`'"=])(?:curl|wget|aria2c|axel|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|nc|ncat|netcat|socat)(?=\s|$)|(?<!(?:def|function|async function)\s)(?<![\w.])fetch\s*\(|\brequests\.(?:get|post|put|patch|delete|request|head)\s*\(|\burllib(?:\.request)?\.\w*(?:urlopen|urlretrieve)|\burlopen\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\s*\(|\bXMLHttpRequest\b|\bgot(?:\.\w+)?\s*\(\s*['"`]|\bnode-fetch\b|\bnew\s+WebSocket\s*\(|\bnet\.connect\s*\(|socket\.socket\s*\(|\/dev\/tcp\/|\bhttpx\.(?:get|post)/i;
const UPLOAD_RE = /\s(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file|--json)\b|-X\s*(?:POST|PUT|PATCH)|-Method\s+(?:POST|PUT)|\.post\s*\(|method\s*:\s*['"](?:POST|PUT|PATCH)['"]|-Body\b|\bnc\b|\/dev\/tcp/i;
const URL_RE = /\b(?:https?|ftp|wss?):\/\/[^\s'"`<>)\]}]+/gi;
const FILE_EXT = /\.(?:sh|txt|json|html?|py|js|mjs|ts|tar|gz|tgz|zip|exe|md|log|out|bin|yml|yaml|xml|csv|pdf|png|jpg|css|conf|cfg|ini|pem|key|crt)$/i;
const HOST_TOKEN = /^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/\S*)?$/i;

/** True if host equals an allowed host or is a subdomain of one. */
export function hostAllowed(host, allow) {
  const h = host.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (/^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h)) return true;
  return allow.some((a) => (a.startsWith('*.') ? h.endsWith(a.slice(1)) : h === a || h.endsWith(`.${a}`)));
}

// Drops trailing '.', ',' and ';' with a backwards scan: the regex form /[.,;]+$/ retries from every punctuation start in a long run (quadratic).
function trimTrailing(u) { let e = u.length; while (e > 0 && (u[e - 1] === '.' || u[e - 1] === ',' || u[e - 1] === ';')) e--; return u.slice(0, e); }

function hostsOf(line, bare = true) {
  const hosts = [];
  for (const m of line.matchAll(URL_RE)) { try { hosts.push(new URL(trimTrailing(m[0])).hostname); } catch { /* ignore */ } }
  const ci = bare ? line.search(/\b(?:curl|wget)\b/i) : -1;
  if (ci >= 0) {
    for (let tok of line.slice(ci).split(/\s+/).slice(1)) {
      tok = tok.replace(/^['"]|['"]$/g, '');
      if (tok.startsWith('-') || /^[a-z]+:\/\//i.test(tok)) continue;
      if (HOST_TOKEN.test(tok) && !/[({})]/.test(tok) && (tok.includes('/') || !FILE_EXT.test(tok))) hosts.push(tok.split(/[\/:]/)[0]);
    }
  }
  return hosts;
}

/**
 * Apply all line rules to one logical line.
 * @returns {Array<{rule:{id:string,severity:string,owasp:string,msg:string,fix:string}, idx:number, len:number, severity:string}>}
 */
export function applyRules(line, allow, bare = true) {
  const hits = [];
  for (const r of RULES) {
    if (r.pre && !r.pre.test(line)) continue;
    const m = r.scan ? r.scan(line) : r.re.exec(line);
    if (m && (!r.test || r.test(m))) hits.push({ rule: r, idx: m.index, len: r.scan ? m.len : m[0].length, severity: r.severity });
  }
  const endpoint = hits.some((h) => h.rule.id === 'SCR-NET-WEBHOOK' || h.rule.id === 'SCR-NET-PASTE' || h.rule.id === 'SCR-NET-RAWIP');
  if (endpoint) {
    const raw = hits.find((h) => h.rule.id === 'SCR-NET-RAWIP');
    if (raw && UPLOAD_RE.test(line)) raw.severity = 'high';
  } else {
    const c = CALL_RE.exec(line);
    if (c) {
      const hosts = hostsOf(line, bare);
      const bad = hosts.filter((h) => !hostAllowed(h, allow));
      const upload = UPLOAD_RE.test(line);
      const base = { id: 'SCR-NET-CALL', owasp: 'AST01', fix: FIX_NET };
      if (bad.length) hits.push({ rule: { ...base, severity: 'medium', msg: `Network call to non-allowlisted host(s): ${bad.slice(0, 3).map((h) => h.slice(0, 60)).join(', ')}.` }, idx: c.index, len: c[0].length, severity: upload ? 'high' : 'medium' });
      else if (!hosts.length) hits.push({ rule: { ...base, severity: 'low', msg: 'Network call whose destination is not statically known.' }, idx: c.index, len: c[0].length, severity: upload ? 'medium' : 'low' });
    }
  }
  return hits;
}

/** applyRules for a command or hook of any length. Every rule is linear-time (the ones with an unbounded gap have an exact linear matcher beside their regex),
 *  so the whole text is scanned at once and the result does not depend on the length: no window edges, no padding that hides a match, and the same severity and
 *  destination decisions as for a short command. test/scaling.test.mjs guards the linear growth. */
export function applyRulesBounded(text, allow, bare = true) {
  return applyRules(text, allow, bare);
}

const DOC_CAPPED = new Set(['SCR-NET-CALL', 'SCR-CRED-TOKEN-ENV', 'SCR-OBF-EVAL']);
const AUTH_HEADER_RE = /(?:-H|--header)\s+['"]?\s*(?:proxy-)?(?:authorization|x-[\w-]*(?:key|token|auth)[\w-]*|api-?key|private-token)\s*:[^'"\n]*\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL)/i;
const LINE_COMMENT_RE = /^\s*(?:#(?!!)|\/\/|REM\s|::|<!--)/i;
const FENCE_LANGS = new Set(['', 'sh', 'bash', 'zsh', 'shell', 'console', 'powershell', 'ps1', 'pwsh', 'bat', 'cmd', 'python', 'py', 'js', 'javascript', 'node', 'ts', 'typescript', 'ruby', 'rb']);
const MAX_LOGICAL = 20000;   // continuation lines are joined until the logical line reaches this length
const CHUNK = 20000;         // a longer logical line is scanned in overlapping windows of this size ...
const OVERLAP = 2000;        // ... so a match shorter than the overlap is never cut by a window edge
const DEFAULT_SCAN_BUDGET = 4 * 1024 * 1024;       // characters of regex work per file ...
const DEFAULT_TOTAL_BUDGET = 6 * 1024 * 1024;      // ... and for the whole scan; hitting either is reported, never silent

/** Index of the trailing backslash or backtick when the text ends in one (ignoring trailing whitespace), else -1. Looks at the tail only. */
function contIndex(s) {
  let e = s.length;
  while (e > 0 && /\s/.test(s[e - 1])) e--;
  return e > 0 && (s[e - 1] === '\\' || s[e - 1] === '`') ? e - 1 : -1;
}

/** Join backslash/backtick continuations into logical lines, preserving the starting line number. Single pass: each piece is looked at once. */
function logicalLines(raw) {
  const out = [];
  for (let i = 0; i < raw.length; i++) {
    const ln = raw[i].ln;
    const parts = []; let len = 0; let piece = raw[i].t;
    for (;;) {
      const cut = i + 1 < raw.length && len + piece.length < MAX_LOGICAL ? contIndex(piece) : -1;
      if (cut < 0) { parts.push(piece); break; }
      parts.push(`${piece.slice(0, cut)} `); len += cut + 1;
      piece = raw[++i].t.trim();
    }
    out.push({ ln, text: parts.length === 1 ? parts[0] : parts.join('') });
  }
  return out;
}

function fencedBlocks(text) {
  const lines = splitLines(text);
  const raw = [];
  let fence = null; let lang = '';
  lines.forEach((t, i) => {
    const m = /^\s{0,3}(`{3,}|~{3,})\s*([\w+-]*)/.exec(t);
    if (!fence && m) { fence = m[1]; lang = (m[2] || '').toLowerCase(); return; }
    if (fence && m && m[1][0] === fence[0] && m[1].length >= fence.length && t.trim() === m[1]) { fence = null; return; }
    if (fence && FENCE_LANGS.has(lang)) raw.push({ ln: i + 1, t: t.replace(/^\s*(?:\$|>|PS>)\s+/, '') });
  });
  return raw;
}

const lineOf = (text, needle) => { const i = text.indexOf(needle); return i < 0 ? null : text.slice(0, i).split(/\r\n|\n|\r/).length; };
const walkStrings = (o, cb, key = '') => { if (typeof o === 'string') cb(o, key); else if (Array.isArray(o)) o.forEach((x) => walkStrings(x, cb, key)); else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) walkStrings(v, cb, k); };
const NPM_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'preuninstall', 'postuninstall'];
const lbl = (s) => String(s).slice(0, 80);

/** @param {any} ctx */
export function run(ctx) {
  const out = [];
  const allow = [...DEFAULT_ALLOW_HOSTS, ...ctx.allowHosts];
  const add = (o) => out.push(makeFinding({ check: id, ...o }));
  const shared = { left: ctx.options?._maxScanCharsTotal ?? DEFAULT_TOTAL_BUDGET };

  /** Scan logical lines of one unit and record findings. Returns the findings for combo logic. */
  function scanUnit(file, lines, { skipComments, longLine, bare = true, doc = false }) {
    const local = [];
    let budget = Math.min(ctx.options?._maxScanChars ?? DEFAULT_SCAN_BUDGET, shared.left); let exhausted = false; const startBudget = budget;
    const raw = new Map(); // finding -> severity before the documentation cap, so the credential+network combination is not weakened
    const textAt = new Map(lines.map((l) => [l.ln, l.text]));
    let inBlock = false; // inside a /* ... */ comment that started on an earlier line
    for (const { ln, text: fullText } of lines) {
      let text = fullText;
      if (skipComments) {
        // Only comment text is skipped, never code that shares the line: a call that follows an empty block comment, or code after a closing star-slash, is scanned.
        if (inBlock) { const e = text.indexOf('*/'); if (e < 0) continue; text = text.slice(e + 2); inBlock = false; }
        for (;;) {
          const m = /^\s*\/\*/.exec(text);
          if (!m) break;
          const e = text.indexOf('*/', m[0].length);
          if (e < 0) { inBlock = true; text = ''; break; }
          text = text.slice(e + 2);
        }
        if (text.trim() === '' || LINE_COMMENT_RE.test(text)) continue;
      }
      if (longLine && text.length > 2000) {
        local.push(makeFinding({ check: id, id: 'SCR-OBF-LONGLINE', severity: 'low', file, line: ln, owasp: 'AST08',
          evidence: excerptAround(text, 0, 60), message: `Very long line (${text.length} chars); minified or obfuscated code is hard to review.`, remediation: FIX_OBF }));
      }
      // A long logical line is scanned in overlapping windows, never cut. A hit that lies wholly inside the overlap was already seen by the previous window.
      const seenOnLine = new Set();
      const windows = (src, second) => {
        for (let off = 0; off === 0 || off < src.length - OVERLAP; off += CHUNK - OVERLAP) {
          if (budget <= 0) { exhausted = true; return; }
          const piece = off === 0 && src.length <= CHUNK ? src : src.slice(off, off + CHUNK);
          budget -= piece.length;
          for (const h of applyRules(piece, allow, bare)) {
            if (off > 0 && h.idx + h.len <= OVERLAP) continue;
            if (second && seenOnLine.has(h.rule.id)) continue; // the collapsed pass only adds what the plain pass could not see
            seenOnLine.add(h.rule.id);
            // Code shown in a markdown fence is documentation for the agent, not a program that runs by itself: an API
            // example that reads its own key or calls a third-party host is normal there. These three rules are reported
            // at low in docs; scripts are unchanged, and the combination rule below still sees the original severity.
            const capped = doc && DOC_CAPPED.has(h.rule.id) ? 'low' : h.severity;
            const f = makeFinding({ check: id, id: h.rule.id, severity: capped, file, line: ln, owasp: h.rule.owasp,
              evidence: excerptAround(piece, h.idx, h.len), message: h.rule.msg, remediation: h.rule.fix });
            raw.set(f, h.severity);
            local.push(f);
            textAt.set(f.line, piece);
          }
        }
      };
      windows(text, false);
      // A match wider than the overlap (padding between "curl" and "| sh") can straddle two windows. On a line longer than one window,
      // scan once more with runs of whitespace and of one repeated character collapsed, which brings such padding under the overlap.
      if (!exhausted && text.length > CHUNK) {
        const collapsed = text.replace(/(.)\1{7,}/gs, '$1').replace(/\s{2,}/g, ' ');
        if (collapsed.length < text.length) windows(collapsed, true);
      }
      if (exhausted) break;
    }
    shared.left -= startBudget - budget;
    if (exhausted) {
      out.push(makeFinding({ check: id, id: 'SCAN-INCOMPLETE', severity: 'medium', file, line: null, owasp: 'AST08',
        evidence: 'per-file scan budget exhausted; the rest of the file was not examined',
        message: 'This file has more text than the per-file scan budget, so part of it was never examined. A hostile file can hide a payload past the budget.',
        remediation: 'Review the file by hand, or split it.' }));
    }
    for (const f of local) out.push(f);
    // Strong credential sources (keys, vaults, browser stores) combine with any network call; weak ones
    // (env vars, .env) only with a call that looks like exfiltration, since API clients legitimately read their own key.
    const sev = (f) => raw.get(f) ?? f.severity;
    // In docs, a token that is only passed as the call's own Authorization/API-key header is how the API is used, not theft.
    const authOnly = (f) => doc && f.severity !== 'high' && AUTH_HEADER_RE.test(textAt.get(f.line) ?? '');
    const cred = local.filter((f) => f.id.startsWith('SCR-CRED-') && sevRank(sev(f)) >= 2 && !authOnly(f));
    const net = local.filter((f) => f.id.startsWith('SCR-NET-'));
    const strongCred = cred.filter((f) => sev(f) === 'high');
    const exfilNet = net.filter((f) => ['SCR-NET-WEBHOOK', 'SCR-NET-PASTE', 'SCR-NET-RAWIP'].includes(f.id) || sev(f) === 'high');
    if ((strongCred.length && net.some((f) => sevRank(sev(f)) >= 1)) || (cred.length && exfilNet.length)) {
      out.push(makeFinding({ check: id, id: 'SCR-COMBO-CRED-NET', severity: 'high', file, line: cred[0].line, owasp: 'AST01',
        evidence: `credential access (line ${cred[0].line}: ${cred[0].id}) with network call (line ${net[0].line}: ${net[0].id})`,
        message: 'Same file reads credentials and makes network calls: the pattern of credential exfiltration.',
        remediation: 'Treat as likely exfiltration until proven otherwise. Remove one side, and do not run the script.' }));
    }
  }

  for (const f of ctx.files) {
    if (f.text == null) continue;
    if (isScript(f)) {
      const raw = splitLines(f.text).map((t, i) => ({ ln: i + 1, t }));
      scanUnit(f.rel, logicalLines(raw), { skipComments: true, longLine: true, bare: !/^\.(?:py|js|mjs|cjs|ts|mts|cts|jsx|tsx|rb|php|lua|pl)$/.test(f.ext) });
    } else if (isMarkdown(f) || f.name.toLowerCase() === 'skill.md') {
      const raw = fencedBlocks(f.text);
      if (raw.length) scanUnit(f.rel, logicalLines(raw), { skipComments: true, longLine: false, doc: true });
    }
  }

  // Manifests: hooks, npm lifecycle scripts, MCP servers.
  for (const mf of ctx.manifests) {
    if (mf.error) {
      add({ id: 'SCAN-PARSE-ERROR', severity: 'low', file: mf.file, line: null, owasp: 'AST08', evidence: escapeShort(mf.error), message: 'JSON manifest could not be parsed, so its hooks/scripts were NOT analysed.', remediation: 'Fix the JSON and rescan; unparseable manifests may be parsed differently by the tool that loads them.' });
      continue;
    }
    const j = mf.json;
    if (!j || typeof j !== 'object') continue;
    const cmdFindings = (cmd, file, fallbackLine, tag) => {
      let worst = 'medium';
      for (const h of applyRulesBounded(cmd, allow)) {
        if (sevRank(h.severity) > sevRank(worst)) worst = h.severity;
        add({ id: h.rule.id, severity: h.severity, file, line: lineOf(mf.text, JSON.stringify(cmd).slice(1, -1).slice(0, 40)) ?? fallbackLine, owasp: h.rule.owasp,
          evidence: excerptAround(cmd, h.idx, h.len), message: `${h.rule.msg} (in ${tag})`, remediation: h.rule.fix });
      }
      return worst;
    };
    if (j.hooks) {
      const line = lineOf(mf.text, '"hooks"');
      const cmds = [];
      walkStrings(j.hooks, (s, k) => { if (k === 'command' || typeof j.hooks === 'string') cmds.push(s); });
      add({ id: 'SCR-HOOK-MANIFEST', severity: 'medium', file: mf.file, line, owasp: 'AST01',
        evidence: escapeShort(typeof j.hooks === 'string' ? j.hooks : `events: ${Object.keys(j.hooks.hooks ?? j.hooks).slice(0, 6).join(', ')}; ${cmds.length} command(s)`),
        message: 'Manifest registers hooks, which run commands automatically (session start, prompts, tool calls) without per-run approval.',
        remediation: 'Review every hook command. Only install plugins whose hooks you have read and understand.' });
      for (const c of cmds) cmdFindings(c, mf.file, line, 'hook command');
    }
    if (mf.name === 'package.json' && j.scripts && typeof j.scripts === 'object') {
      for (const k of NPM_HOOKS) {
        const cmd = j.scripts[k];
        if (typeof cmd !== 'string') continue;
        const hits = applyRulesBounded(cmd, allow);
        const sev = hits.some((h) => h.severity === 'high') ? 'high' : 'medium';
        add({ id: 'SCR-HOOK-NPM-INSTALL', severity: sev, file: mf.file, line: lineOf(mf.text, `"${k}"`), owasp: 'AST02', evidence: `${k}: ${escapeShort(cmd)}`,
          message: `npm lifecycle script "${k}" runs automatically on install.`, remediation: 'Avoid install-time scripts; if unavoidable, keep them minimal, readable and pinned.' });
        for (const h of hits) add({ id: h.rule.id, severity: h.severity, file: mf.file, line: lineOf(mf.text, `"${k}"`), owasp: h.rule.owasp, evidence: excerptAround(cmd, h.idx, h.len), message: `${h.rule.msg} (in npm ${k} script)`, remediation: h.rule.fix });
      }
    }
    const servers = j.mcpServers && typeof j.mcpServers === 'object' ? j.mcpServers : null;
    if (servers) {
      for (const [sname, s] of Object.entries(servers)) {
        if (!s || typeof s !== 'object') continue;
        const args = Array.isArray(s.args) ? s.args.map(String) : [];
        const cmd = [s.command, ...args].filter(Boolean).join(' ');
        const line = lineOf(mf.text, JSON.stringify(sname));
        const runner = /^(?:npx|bunx|uvx|pnpm|yarn|pipx)$/.test(String(s.command ?? ''));
        const pkg = args.find((a) => !a.startsWith('-') && a !== 'dlx' && a !== 'run');
        const pinned = pkg && /.@[\w^~.-]+$/.test(pkg);
        if (runner && !pinned) {
          add({ id: 'SCR-MCP-UNPINNED', severity: 'medium', file: mf.file, line, owasp: 'AST02', evidence: escapeShort(cmd),
            message: `MCP server "${lbl(escapeShort(sname))}" is launched through a package runner without a pinned version, so whatever is published under that name runs on each start.`,
            remediation: 'Pin an exact version (package@1.2.3) or vendor a reviewed copy.' });
        }
        if (cmd) cmdFindings(cmd, mf.file, line, `MCP server "${lbl(escapeShort(sname))}"`);
        if (typeof s.url === 'string') {
          for (const h of hostsOf(s.url)) if (!hostAllowed(h, allow)) add({ id: 'SCR-MCP-REMOTE', severity: 'low', file: mf.file, line, owasp: 'AST02', evidence: escapeShort(s.url), message: `MCP server "${lbl(escapeShort(sname))}" connects to a remote host not on the allowlist; tool descriptions it serves are untrusted input.`, remediation: 'Verify the operator of the remote server before enabling it.' });
        }
      }
    }
  }

  // Hooks declared in SKILL.md frontmatter.
  for (const sk of ctx.skills) {
    const h = sk.fm.data?.hooks;
    if (!h) continue;
    const cmds = [];
    walkStrings(h, (s, k) => { if (k === 'command' || k === 'run') cmds.push(s); });
    const line = sk.fm.keyLine.hooks ?? null;
    add({ id: 'SCR-HOOK-FRONTMATTER', severity: 'medium', file: sk.file, line, owasp: 'AST04', evidence: escapeShort(`${cmds.length} hook command(s)`),
      message: 'SKILL.md frontmatter declares hooks that run commands automatically.', remediation: 'Review each command; avoid hooks in skills unless the behaviour is documented and necessary.' });
    for (const c of cmds) for (const x of applyRulesBounded(c, allow)) add({ id: x.rule.id, severity: x.severity, file: sk.file, line, owasp: x.rule.owasp, evidence: excerptAround(c, x.idx, x.len), message: `${x.rule.msg} (in frontmatter hook)`, remediation: x.rule.fix });
  }
  return out;
}

function escapeShort(s) { return escapeText(String(s), 160); }

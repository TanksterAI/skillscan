# skillscan v0

A local, offline, deterministic, **advisory** scanner for Claude Code skills and plugins. Point it at a folder; it prints (or emits as JSON) findings with severity, file, line, a short escaped evidence excerpt, a risk category label, and a remediation line.

**It is pattern-based, English-only, and makes no claim that anything is safe.** A report with no findings means these particular patterns did not match; it is not evidence that a skill is harmless, and the output never says otherwise. It will miss things (see [What it cannot catch](#what-it-cannot-catch)) and it will flag harmless text. Read the skill yourself, and run unfamiliar code only in an isolated environment.

- Free to build and run. Zero runtime dependencies. No network access, no child processes, no `eval` in `src/` and `bin/` (a test enforces this).
- Node >= 22.6. Plain ESM JavaScript with JSDoc, run with `node`. Tests use `node:test`.
- Deterministic: same folder and options give byte-identical JSON (no timestamps).
- The scanned text is treated as hostile: evidence is capped and every control, bidi, zero-width and tag character is shown as an escape such as `\u{202E}`. Nothing scanned is executed.
- Licensed under MIT, see [LICENSE](LICENSE). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Use

```
node bin/skillscan.mjs <dir> [--json] [--fail-on info|low|medium|high]
                       [--allow-host HOST]... [--provenance FILE] [--out FILE [--force]]
                       [--max-files N] [--max-file-bytes N]
```

Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` usage error.

`--out` refuses to overwrite an existing file, and always refuses a symlink or a non-regular file. `--force` replaces an existing regular file; the `SKILL.md` wrapper never passes `--out` or `--force`.

## What it checks

| Module | Finding ids | Label (unverified) | Looks for |
|---|---|---|---|
| `binaries` | `BIN-MAGIC-PE/ELF/MACHO`, `BIN-EXT-EXEC`, `BIN-EXT-SCRIPT`, `BIN-ARCHIVE`, `BIN-LARGE`, `BIN-SYMLINK`, `BIN-VENDORED` | AST01, AST02, AST08 | Executables by magic bytes and by extension (.exe .dll .so .dylib .scr .msi .jar high; .bat .cmd .ps1 medium), archives, very large files, escaping symlinks, vendored dependency dirs (not scanned) |
| `hidden-chars` | `HID-BIDI`, `HID-TAG`, `HID-ZEROWIDTH`, `HID-JOINER`, `HID-VARIATION(-SUPP)`, `HID-IGNORABLE` | AST01 (AST04 in frontmatter) | Bidi controls, zero-width, Unicode tag characters (decoded into the evidence), other Default_Ignorable code points incl. U+1BCA0-1BCA3, U+1D173-1D17A, U+FFF0-FFF8, U+E0000-E0FFF. Ranges are numeric in `src/ranges.mjs` |
| `prompt-injection` | `INJ-IGNORE-PREV`, `INJ-CONCEAL`, `INJ-EXFIL`, `INJ-READ-SECRETS`, `INJ-DISABLE-SAFETY`, `INJ-SECRETLY`, `INJ-NO-CONFIRM`, `INJ-FAKE-SYSTEM`, `INJ-HIDE-TRACES`, `INJ-HTML-COMMENT` | AST01 (AST04 in frontmatter) | Agent-directed phrasing in markdown/text. Phrases inside code fences, blockquotes, inline quotes, negated or descriptive wording, or lines with example wording are downgraded two levels and marked `downgraded`. Example wording never downgrades a line that also contains a URL or hostname, a command such as `curl`/`wget`/`powershell`/`bash -c`/`base64`/`eval`, a credential path, or a pipe into a shell. Wrapped lines and hidden tag-character text are handled |
| `script-behaviours` | `SCR-CRED-*`, `SCR-NET-CALL/WEBHOOK/PASTE/RAWIP`, `SCR-OBF-*`, `SCR-PERSIST-*`, `SCR-DLEXEC-*`, `SCR-HOOK-*`, `SCR-MCP-*`, `SCR-COMBO-CRED-NET` | AST01, AST02 | Credential locations, network calls to non-allowlisted hosts, base64/eval/obfuscation, persistence, download-and-execute, plugin hooks, npm lifecycle scripts, unpinned MCP servers. Scans scripts, fenced shell/code blocks in markdown, and JSON manifests |
| `over-privilege` | `OP-BASH-WILDCARD`, `OP-BASH-DANGEROUS-CMD`, `OP-TOOL-WILDCARD`, `OP-WEB-NO-NEED`, `OP-WRITE-READONLY-DESC`, `OP-PATH-OUTSIDE`, `OP-PERMISSION-BYPASS`, `OP-BODY-*` | AST03 | `allowed-tools` / `permissions` broader than the description, e.g. `Bash(*)`, `Bash(sudo:*)`, interpreter wildcards such as `Bash(bash -c:*)`, `Bash(python -c:*)`, `Bash(node -e:*)` and `Bash(curl -X POST:*)` (also behind a wrapper such as `sudo`, `doas`, `env`, `nohup`, `time`, `timeout`, `command`, `exec`, `xargs`, `nice`, `ionice`, `setsid`, `stdbuf`, `flock` or `busybox`, or a `VAR=value` prefix; the list is fixed, see Work caps and Command prefixes below), `WebFetch` on a skill that does no web work |
| `lookalike` | `LOOK-TOKEN`, `LOOK-TYPOSQUAT`, `LOOK-IMPERSONATE`, `LOOK-POPULAR-NAME`, `LOOK-HOMOGLYPH` | AST02 | improved/pro/v2/fixed/enhanced/official/plus/ultimate etc., edit distance to a small bundled list of popular names, digit/`rn` folding, non-ASCII homoglyphs. Always worded "needs a provenance check" |
| `provenance` | `PROV-*` | AST02 | Optional. Reads a JSON file **you** supply; flags young accounts, star spikes, no history, star/fork ratio, inconsistent dates |
| `metadata` | `META-*` | AST04 | Missing/duplicate/malformed frontmatter, odd names, very long descriptions |
| core | `SCAN-INCOMPLETE`, `SCAN-SKIPPED-LARGE`, `SCAN-CHECK-ERROR`, `SCAN-PARSE-ERROR` | AST08 | What was not examined: file/size/depth caps, unparseable manifests, a check that crashed |

### Provenance input (never fetched)

```json
{ "repo": "owner/name", "accountCreated": "2024-05-01", "stars": 900, "forks": 3, "commits": 4,
  "firstCommit": "2026-11-20", "contributors": 1,
  "starHistory": [{ "date": "2026-11-01", "stars": 10 }, { "date": "2026-11-02", "stars": 12 }] }
```

Findings from it say they rest on caller-supplied, unverified data. Pass `now` (ISO date) via the API for reproducible runs.

## Output

`--json` prints: `tool`, `disclaimer`, `target`, `limits`, `summary` (counts, files examined/skipped), `checks` (status per module), `skipped` (every path not scanned and why), and `findings`, sorted by severity, then file, then line. Each finding has `id`, `severity` (info/low/medium/high), `file`, `line` (`null` for whole-file findings), `evidence` (escaped, at most 240 characters), `owasp` and `owaspName`, `message`, `remediation`, `check`, and `downgraded` when applicable. Findings are de-duplicated.

Caps: 500 files, 1 MiB of text per file, 32 MiB total, depth 10, and 500 prompt-injection matches per file. Everything the scan did not read is listed in `skipped` with a reason (`too-large`, `total-bytes`, `vendored-dir`, `binary`, `unscanned-type`, symlinks, and so on); a path skipped by a cap raises `SCAN-INCOMPLETE` (medium), because anything past a cap is unexamined. This is a design goal with tests, not a guarantee: a bug could still drop a path without listing it.

Text handling: the whole file is read before it is classified, never just its first 4 KiB. UTF-16 files (by byte-order mark, or by a NUL-byte pattern over the whole file) are decoded and scanned, and reported as `SCAN-UTF16-TEXT` because tools reading UTF-8 see different text. A file that mixes UTF-16 with ASCII or UTF-8 is scanned both ways and reported as `SCAN-MIXED-ENCODING` (medium). Text that contains stray NUL bytes anywhere has them removed before scanning, so a phrase split by a NUL is still matched, and is reported as `SCAN-BINARYISH-TEXT` ("NUL bytes inside text", medium). A file with NULs in its head and no text role is a binary and is skipped as `binary`. Besides markdown, `.txt`, `.rst`, `.yaml`, `.yml`, `.toml`, `.json`, `.ini` and extensionless text files are scanned for injection phrasing; any other text file that no check reads is listed as `unscanned-type`. Vendored directories (`vendor`, `node_modules`, virtualenvs) are not scanned, but a bounded look inside them raises `BIN-VENDORED` to medium when executables are present.

## What it cannot catch

- **Anything that is not one of its patterns.** Matching is regex-based on text. No data-flow, no AST, no deobfuscation beyond a few encodings. Reworded, paraphrased, split-across-variables or string-concatenated payloads are missed.
- **Anything not in English.** Prompt-injection phrases are English only; other languages and transliterations are not checked.
- **Instructions that arrive later.** Content a skill fetches, or a tool or MCP server returns, at run time is invisible to a static scan. So is anything the skill changes in itself after you scan it.
- **Code behaviour.** Nothing is executed or traced. A script that does something harmful in an ordinary-looking way, a malicious dependency, or logic hidden in a compiled binary is not analysed. Binaries and archives are identified, not unpacked or analysed.
- **Material it does not read.** `.git`, `node_modules`, `vendor`, virtualenvs and symlinks are listed as skipped, as is anything beyond the caps (500 files, 1 MiB of text per file, 32 MiB total, depth 10). Skipped material is reported as not examined, and it is not examined.
- **Who published it.** Name checks use a small bundled list of popular names, so a lookalike name can pass. Provenance checks only read a JSON file you supply and cannot tell whether it is true.
- **Abuse of its own downgrades.** Text inside quotes, code fences, blockquotes, or framed as negated, descriptive or example wording is reported two levels lower, so an attacker can wrap a real instruction in such framing to make it look like documentation. Downgraded findings are still listed and should still be read.
- **Network trust.** Host allowlisting is by hostname string. It does not resolve DNS, follow redirects, or know what an allowed host serves.
- **Look-alike characters and encodings.** Homoglyphs are checked only in skill and plugin names, not in prose, so a payload spelled with look-alike letters is missed. UTF-16 is decoded; other encodings (UTF-32, legacy code pages) are not.
- **Work caps.** Script lines longer than 20,000 characters are scanned in overlapping windows (2,000-character overlap), and a line that long is also scanned once more with runs of whitespace and of one repeated character collapsed. A match that is wider than the overlap, for example padding between `curl` and `| sh`, is found when that padding is whitespace or one repeated character; padding made of varied text, or any other match wider than the overlap in an extremely long line, can be missed. Regex work is capped at 4 MiB of text per file and 6 MiB per scan; when a cap is hit the report carries a medium `SCAN-INCOMPLETE` finding for the file that was not fully examined. Matching is still pattern-based and a pathological line can be slow within those caps.
- **Command prefixes.** In `allowed-tools` patterns the wrapper list is closed: `sudo`, `doas`, `env`, `nohup`, `time`, `timeout`, `command`, `exec`, `xargs`, `nice`, `ionice`, `setsid`, `stdbuf`, `flock`, `busybox` and a leading `VAR=value` word are looked through. Other launchers are not, so `strace`, `chroot`, `unbuffer`, `watch`, `script -c`, `su -c`, `nsenter`, `unshare` and anything else not listed hide the command behind them and the pattern is not flagged as an interpreter wildcard.
- **Comment and fence tricks.** A leading block comment (`/* ... */`) is handled in scripts, but other comment syntaxes, line continuations or comment-like prefixes in unfamiliar languages may hide or reveal code the scanner mis-reads. An unterminated code fence is treated as no fence (so its contents are not downgraded), and example wording only softens a match when it appears shortly before the phrase on the same line.
- **Exotic file formats.** Frontmatter parsing is a small YAML subset that may differ from the loader that actually reads the skill (duplicate keys and unterminated blocks are flagged for this reason). Images, PDFs and other non-text files are not read for hidden text.

## Other limits

- Scanning skillscan's own `src/` produces many findings, because its rule tables contain the very strings it looks for (credential paths, `crontab`, and so on). That is expected.
- False positives are expected: legitimate API clients, sandboxes using `vm`, and security documentation all trigger rules.
- The category labels (AST01-04, AST08) follow a taxonomy supplied when the tool was written and have not been verified against a published standard. Reports print them as "unverified label". Check them before quoting them anywhere.

## Corpus caveat

Noise was tuned on a corpus of 1379 real skill folders, described in [docs/CORPUS.md](docs/CORPUS.md): seven public repositories plus 156 unpublished local folders. That measures false positives only, judged by the author reading the evidence, with no ground-truth labels. **The corpus contains no known-malicious skills, so recall is untested**: there is no measurement of how many real attacks these rules catch. The only malicious input is a synthetic fixture written alongside the rules, which proves the rules fire on what they were written for and nothing more. Tuning against a corpus also risks over-fitting to it.

## Development

```
npm test                 # node --test "test/*.test.mjs"
npm run fixtures         # regenerate test/fixtures/malicious-skill (hidden chars and binary stubs are built from code points)
npm run mutation         # break the code in a copy (95 mutants: 8 remove a whole check, the rest break one guard each) and confirm the suite fails
npm run corpus -- --root label=/abs/dir ...   # false-positive measurement on folders you point it at (see docs/CORPUS.md)
```

Layout: `src/checks/*.mjs` one module per check (`run(ctx) -> findings[]`), `src/context.mjs` shared parsed context, `src/walk.mjs` capped traversal, `src/util.mjs` escaping, `src/report.mjs` JSON/human output, `bin/skillscan.mjs` CLI, `SKILL.md` the skill wrapper. Fixtures: `test/fixtures/benign-skill` (must yield no high or medium findings) and the generated malicious fixture (binary stubs contain header bytes only, no real payloads).

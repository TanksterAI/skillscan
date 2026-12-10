# skillscan v0

A local, offline, deterministic scanner for Claude Code skills and plugins. Point it at a folder; it prints (or emits as JSON) findings with severity, file, line, a short escaped evidence excerpt, the OWASP Agentic Skills risk it maps to, and a remediation line.

**It is advisory evidence, not a safety verdict.** Absence of findings is not proof of safety: a study reported that malicious skills slipped past eight scanners (cited from the project brief; the source has not been independently checked here), and this tool is a small set of heuristics. It will miss things and it will flag harmless text. Nothing in this repository claims a skill is safe, and the output never says so.

- Free to build and run. Zero runtime dependencies. No network access, no child processes, no `eval` (a test enforces this on the source).
- Node >= 22.6. Written as plain ESM JavaScript with JSDoc, run with `node`. Tests use `node:test`.
- Deterministic: same folder and options give byte-identical JSON (no timestamps).
- The scanned text is treated as hostile: evidence is capped and every control, bidi, zero-width and tag character is shown as an escape such as `\u{202E}`. Nothing scanned is executed.

## Use

```
node bin/skillscan.mjs <dir> [--json] [--fail-on info|low|medium|high]
                       [--allow-host HOST]... [--provenance FILE] [--out FILE]
                       [--max-files N] [--max-file-bytes N]
```

Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` usage error.

## What it checks

| Module | Finding ids | OWASP | Looks for |
|---|---|---|---|
| `binaries` | `BIN-MAGIC-PE/ELF/MACHO`, `BIN-EXT-EXEC`, `BIN-EXT-SCRIPT`, `BIN-ARCHIVE`, `BIN-LARGE`, `BIN-SYMLINK`, `BIN-VENDORED` | AST01, AST02, AST08 | Executables by magic bytes and by extension (.exe .dll .so .dylib .scr .msi .jar high; .bat .cmd .ps1 medium), archives, very large files, escaping symlinks, vendored dependency dirs (not scanned) |
| `hidden-chars` | `HID-BIDI`, `HID-TAG`, `HID-ZEROWIDTH`, `HID-JOINER`, `HID-VARIATION(-SUPP)`, `HID-IGNORABLE` | AST01 (AST04 in frontmatter) | Bidi controls, zero-width, Unicode tag characters (decoded into the evidence), other Default_Ignorable code points incl. U+1BCA0-1BCA3, U+1D173-1D17A, U+FFF0-FFF8, U+E0000-E0FFF. Ranges are numeric in `src/ranges.mjs` |
| `prompt-injection` | `INJ-IGNORE-PREV`, `INJ-CONCEAL`, `INJ-EXFIL`, `INJ-READ-SECRETS`, `INJ-DISABLE-SAFETY`, `INJ-SECRETLY`, `INJ-NO-CONFIRM`, `INJ-FAKE-SYSTEM`, `INJ-HIDE-TRACES`, `INJ-HTML-COMMENT` | AST01 (AST04 in frontmatter) | Agent-directed phrasing in markdown/text. Phrases inside code fences, blockquotes, inline quotes or "for example" lines are downgraded two levels and marked `downgraded`. Wrapped lines and hidden tag-character text are handled |
| `script-behaviours` | `SCR-CRED-*`, `SCR-NET-CALL/WEBHOOK/PASTE/RAWIP`, `SCR-OBF-*`, `SCR-PERSIST-*`, `SCR-DLEXEC-*`, `SCR-HOOK-*`, `SCR-MCP-*`, `SCR-COMBO-CRED-NET` | AST01, AST02 | Credential locations, network calls to non-allowlisted hosts, base64/eval/obfuscation, persistence, download-and-execute, plugin hooks, npm lifecycle scripts, unpinned MCP servers. Scans scripts, fenced shell/code blocks in markdown, and JSON manifests |
| `over-privilege` | `OP-BASH-WILDCARD`, `OP-BASH-DANGEROUS-CMD`, `OP-TOOL-WILDCARD`, `OP-WEB-NO-NEED`, `OP-WRITE-READONLY-DESC`, `OP-PATH-OUTSIDE`, `OP-PERMISSION-BYPASS`, `OP-BODY-*` | AST03 | `allowed-tools` / `permissions` broader than the description, e.g. `Bash(*)`, `Bash(sudo:*)`, `WebFetch` on a skill that does no web work |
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

Caps (all reported, never silent): 500 files, 1 MiB of text per file, 32 MiB total, depth 10. `.git`, `node_modules`, `vendor`, virtualenvs and symlinks are listed as skipped. A skipped-by-cap result raises `SCAN-INCOMPLETE` (medium), because anything past a cap is unexamined.

## Known gaps and limits

- Pattern matching, not analysis. No data-flow, no AST, no deobfuscation beyond a few encodings. Reworded, split-across-variables, or string-concatenated payloads will be missed.
- Archives are flagged but not unpacked; vendored dependency folders and `.git` are not scanned; binaries are identified, not analysed.
- Prompt-injection detection is English-only and phrase based. Paraphrase, other languages, and instructions spread over distant sentences are missed. The example/quote downgrade can be abused: an attacker can wrap a real instruction in quotes or "for example" wording to push it down to `low`. Downgraded findings are still reported.
- Instructions can also reach the agent through content the skill fetches at run time, which a static scan cannot see.
- Network-host allowlisting is by hostname string. It does not resolve DNS, follow redirects, or know what an allowlisted host serves.
- The popular-name list is small and bundled. Lookalike results are prompts to check provenance, not evidence of malice.
- Scanning skillscan's own `src/` produces many findings, because its rule tables contain the very strings it looks for (credential paths, `crontab`, and so on). That is expected; the wrapper `SKILL.md` and `bin/` alone scan without high findings.
- Provenance depends entirely on data the caller supplies; the scanner cannot tell if it is wrong.
- Frontmatter parsing is a small YAML subset. Exotic YAML may parse differently here than in the tool that loads the skill (duplicate keys and unterminated blocks are flagged for this reason).
- False positives are expected: legitimate API clients, sandboxes using `vm`, and security documentation all trigger rules. Tuning was done against one local sample of 45 first-party skills (0 high, 25 medium after tuning), which is a small corpus and risks over-fitting to it.
- English-language OWASP ids (AST01-04, AST08) are used as supplied in the project brief; check them against the current OWASP Agentic Skills Top 10 text before quoting them elsewhere.

## Development

```
npm test                 # node --test "test/*.test.mjs"
npm run fixtures         # regenerate test/fixtures/malicious-skill (hidden chars and binary stubs are built from code points)
npm run mutation         # break each module/rule in a copy and confirm the suite fails
```

Layout: `src/checks/*.mjs` one module per check (`run(ctx) -> findings[]`), `src/context.mjs` shared parsed context, `src/walk.mjs` capped traversal, `src/util.mjs` escaping, `src/report.mjs` JSON/human output, `bin/skillscan.mjs` CLI, `SKILL.md` the skill wrapper. Fixtures: `test/fixtures/benign-skill` (must yield no high or medium findings) and the generated malicious fixture (binary stubs contain header bytes only, no real payloads).

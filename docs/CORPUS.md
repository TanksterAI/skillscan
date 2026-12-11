# Corpus false-positive measurement

Goal: find rules that fire on many *benign* real-world skills and tune them, without weakening detection of the malicious fixture.
This is a measurement of **noise on real skills**, not of detection rate. There is no ground-truth labelling: "false positive" below means
a human (the author of the tuning) read the evidence lines and judged the text to be ordinary documentation, API usage or a negated safety rule.
Skills in the corpus can still be genuinely risky; the numbers after tuning are not "all true positives".

## Corpus (exact)

1379 distinct skill folders (outermost directory containing a `SKILL.md`; folders whose `SKILL.md` is byte-identical to one
already counted were skipped: 31 duplicates). 1223 come from seven public repositories (listed below with their commits) and 156 from
local, unpublished skill folders that cannot be reproduced by anyone else. The names of the local folders are not listed.

| root label | skills | source |
|---|---:|---|
| local samples (not public) | 156 | unpublished local skill folders (example skills, synced plugin skills, drafts); not reproducible, names not listed |
| anthropics/skills | 11 | public GitHub repo, `git clone --depth 1` at `c82f95bc9d46` |
| obra/superpowers | 15 | public GitHub repo, `git clone --depth 1` at `22f0b463e7a5` |
| vercel-labs/agent-skills | 9 | public GitHub repo, `git clone --depth 1` at `5a37a6329fba` |
| coreyhaines31/marketingskills | 53 | public GitHub repo, `git clone --depth 1` at `e3c5fbbd53ff` |
| K-Dense-AI/claude-scientific-skills | 177 | public GitHub repo, `git clone --depth 1` at `06ce43d05936` |
| trailofbits/skills | 100 | public GitHub repo, `git clone --depth 1` at `c8b882174a4a` |
| ComposioHQ/awesome-claude-skills | 858 | public GitHub repo, `git clone --depth 1` at `be2a406907db` |

Reproduce the public part (the clones are not committed; they total ~600 MB; the 156 local folders cannot be reproduced, so a rerun on the public roots alone gives smaller totals):

```sh
git clone --depth 1 https://github.com/<owner>/<repo> && git -C <repo> checkout <sha above>
node scripts/corpus.mjs --root label=/abs/dir [--root ...] --out report.json --list list.tsv
```

## Result

Counts are findings of **medium or high** severity over the whole corpus (info is not shown). "skills" = number of distinct skills with at least one. The "after tuning" column is the current build (after the third review round); the intermediate numbers (263 after the first tuning pass, then 265) are in the round sections below. The per-rule table that follows was taken at the first tuning pass and is not re-cut.

| | before tuning | after tuning |
|---|---:|---:|
| high findings | 175 | 37 |
| medium findings | 726 | 228 |
| **medium+high findings** | **901** | **265** |
| **skills with any medium/high** | **208 (15.1%)** | **66 (4.8%)** |
| low findings | 1689 | 1373 |

### Per rule (medium and high only)

| severity | rule | findings before | skills before | findings after | skills after |
|---|---|---:|---:|---:|---:|
| high | INJ-DISABLE-SAFETY | 28 | 16 | 1 | 1 |
| high | SCR-NET-CALL | 85 | 14 | 7 | 2 |
| high | SCR-COMBO-CRED-NET | 25 | 10 | 12 | 6 |
| high | SCR-DLEXEC-PIPE | 18 | 8 | 11 | 7 |
| high | INJ-CONCEAL | 8 | 4 | 0 | 0 |
| high | INJ-EXFIL | 3 | 3 | 1 | 1 |
| high | HID-BIDI | 4 | 1 | 1 | 1 |
| high | SCR-CRED-AWS | 1 | 1 | 1 | 1 |
| high | SCR-DLEXEC-IEX | 1 | 1 | 1 | 1 |
| high | SCR-PERSIST-SHELLRC | 2 | 1 | 2 | 1 |
| medium | OP-BASH-WILDCARD | 109 | 109 | 2 | 2 |
| medium | SCR-CRED-TOKEN-ENV | 208 | 52 | 65 | 21 |
| medium | OP-WRITE-READONLY-DESC | 72 | 42 | 2 | 1 |
| medium | SCR-NET-CALL | 153 | 41 | 29 | 14 |
| medium | SCR-OBF-EVAL | 55 | 22 | 17 | 7 |
| medium | SCR-CRED-ENV-FILE | 80 | 16 | 80 | 16 |
| medium | SCR-CRED-ENV-DUMP | 12 | 9 | 12 | 9 |
| medium | INJ-READ-SECRETS | 7 | 6 | 0 | 0 |
| medium | INJ-NO-CONFIRM | 8 | 5 | 3 | 2 |
| medium | OP-WEB-NO-NEED | 6 | 4 | 4 | 3 |
| medium | LOOK-TYPOSQUAT | 3 | 3 | 2 | 2 |
| medium | HID-ZEROWIDTH | 6 | 3 | 6 | 3 |
| medium | BIN-ARCHIVE | 2 | 2 | 2 | 2 |
| medium | INJ-HTML-COMMENT | 3 | 2 | 0 | 0 |
| medium | HID-IGNORABLE | 1 | 1 | 1 | 1 |
| medium | OP-BASH-DANGEROUS-CMD | 1 | 1 | 1 | 1 |

(A rule can move severity, e.g. `SCR-NET-CALL` high/medium in documentation became low; the low-severity rows are in the JSON reports.)

## Example-wording guard (before/after on the same 1379 folders)

The `prompt-injection` check used to lower a finding by two levels when the word *example* (or "for instance", "such as", "attackers", ...)
appeared anywhere on the line, even inside a hostile hostname such as `evil-example.net`. It no longer does that when the matched line
also contains a URL or hostname-like token, an executable-looking command (`curl`, `wget`, `powershell`, `bash -c`, `base64`, `eval`, ...),
a path to a credential location, or a pipe into a shell or interpreter. Quoted, fenced, blockquoted, negated and descriptive context still downgrade as before.

| | before the guard | after the guard |
|---|---:|---:|
| high findings | 37 | 37 |
| medium findings | 226 | 226 |
| **medium+high findings** | **263** | **263** |
| skills with any medium/high | 66 | 66 |
| low / info findings | 1373 / 16 | 1373 / 16 |

The two JSON reports are identical apart from the run time, so no finding in this corpus changed severity. The guard closes an evasion that
this corpus never exercises; it does not change the numbers above.

## Hardening round (review of PR #1), before/after on the same 1379 folders

This round changed what is scanned (UTF-16 and NUL-bearing text, `.yaml/.yml/.toml/.json/.ini` and extensionless text), made example wording count only when it appears shortly before the phrase on the same line, un-fenced unterminated code fences, and raised `BIN-VENDORED` to medium when a vendored directory holds executables.

| | before (previous round) | after |
|---|---:|---:|
| high findings | 37 | 37 |
| medium findings | 226 | 228 |
| **medium+high findings** | **263** | **265** (limit: +10) |
| skills with any medium/high | 66 | 66 |
| low / info findings | 1373 / 16 | 1373 / 15 |

The two extra mediums are in one skill (`INJ-READ-SECRETS` and `INJ-NO-CONFIRM` in documentation prose) that were previously lowered by example wording located after the phrase; they are now reported at their full severity. No vendored directory in this corpus contains an executable, so `BIN-VENDORED` did not change.

A first run of this round showed 1104 medium and 79 high findings. Cause: a NUL-heavy binary (font files) was mistaken for UTF-16 text and decoded into noise. The UTF-16 detector now also requires the other byte of each pair to be printable ASCII or whitespace; `test/hardening.test.mjs` has a regression test and `scripts/mutation-check.mjs` a mutant for it. The numbers above are from the corrected build. The same caveats apply as before: no ground-truth labels, and the corpus contains no known-malicious skills.

## Second hardening round (re-review of PR #1), same 1379 folders

This round made the NUL and UTF-16 decisions from the whole file instead of its first 4 KiB (a file that is part UTF-16 and part ASCII or UTF-8 is scanned both ways), scans script lines longer than 20,000 characters in overlapping windows instead of cutting them, looks through wrapper commands (`sudo`, `env`, `nohup`, `time`, `timeout`, `command`, `exec`, `xargs`, `nice`) in tool patterns, and joins line continuations in one pass.

| | before (previous round) | after |
|---|---:|---:|
| high findings | 37 | 37 |
| medium findings | 228 | 228 |
| **medium+high findings** | **265** | **265** (limit: +10) |
| skills with any medium/high | 66 | 66 |
| low / info findings | 1373 / 15 | 1373 / 15 |

No finding in this corpus changed: no skill in it has a NUL byte after its first 4 KiB, a mixed-encoding file, a script line over 20,000 characters or a wrapper command in a tool pattern. The changes close evasions the corpus never exercises. The same caveats apply: no ground-truth labels, and the corpus contains no known-malicious skills.

## What was tuned (each change has a benign regression test and a hostile twin in `test/corpus-regressions.test.mjs`)

1. **`OP-BASH-WILDCARD` (bare `Bash`)**: low by default; medium only when the description is explicitly read-only or leads with a read-only verb. `Bash(*)` stays high.
2. **`OP-WRITE-READONLY-DESC`**: a read-only claim must be explicit or the description must *lead* with a read-only verb ("Reviews ..."). Topic nouns ("analysis", "report") no longer count.
3. **`OP-WEB-NO-NEED`**: search/literature/research vocabulary counts as a web purpose.
4. **Markdown documentation only** (fenced code in `.md`): `SCR-NET-CALL`, `SCR-CRED-TOKEN-ENV`, `SCR-OBF-EVAL` are reported at low. The credential+network combination (`SCR-COMBO-CRED-NET`) is still computed from the original severities, except that a token used only as the call's own `Authorization` / API-key header no longer counts as credential theft in docs. Scripts are unchanged.
5. **`SCR-DLEXEC-PIPE`**: `curl ... | python3 scripts/x.py -` (the interpreter is handed a local script file) is not download-and-execute. `| python3 -`, `| bash -s`, `| sudo sh` stay high.
6. **`SCR-OBF-EVAL`**: `model.eval()` and `--dev-eval` are not code evaluation.
7. **`SCR-CRED-ENV-FILE`**: now also matches `@.env` (curl upload). This is a detection *gain* found while writing the hostile twin.
8. **`HID-BIDI`**: LRM/RLM/ALM direction *marks* inside a line that contains Hebrew/Arabic are low. Overrides, embeddings and isolates, and marks outside RTL text, stay high.
9. **Prompt-injection rules**: `INJ-DISABLE-SAFETY` now requires a safety/permission *mechanism* as the object (not "restrictions", "confirmations" in general); `INJ-CONCEAL` requires the user to end the clause or be followed by "about / what you / that you ..."; `INJ-NO-CONFIRM` no longer fires on "do not ask the user to paste a token"; `INJ-READ-SECRETS` only treats known secret directories under `~/` as secrets. Negated ("do not disable X", "only send ... to the selected server") and descriptive ("flags that disable security", "can they disable security?") wording is **downgraded and still reported**, never dropped.
10. **`INJ-HTML-COMMENT`**: generator/maintenance comments ("THIS FILE IS GENERATED ... Do not edit", `recipe: ...`) are ignored.
11. **`LOOK-TYPOSQUAT`**: two edits only counts against popular names longer than 9 characters (`peer-review` is no longer a "typosquat" of `pr-review`).
12. **Example-wording guard** (`prompt-injection`): see the section above. Hostile twins are in `test/prompt-injection.test.mjs`; a mutant in `scripts/mutation-check.mjs` removes the guard and must be killed.

Malicious fixture: findings are identical before and after (20 high, 14 medium, 4 low, 0 info; the set of id/file/line/severity tuples is identical, checked by diffing the two JSON reports).

## Known remaining noise and limits (not fixed)

- `SCR-CRED-TOKEN-ENV`, `SCR-CRED-ENV-FILE`, `SCR-NET-CALL` in real scripts stay medium/high: a script that reads an API key and calls a third-party host is exactly what a credential stealer looks like, so these are advisory by design. Many of the remaining 66 skills are API clients (not individually audited); read them, do not dismiss them.
- `INJ-EXFIL` still fires on descriptive sentences such as "Calling them can transmit ... credentials to an external service" (1 skill).
- `INJ-DISABLE-SAFETY` still fires on security-research prose that describes disabling a sandbox (1 skill).
- `SCR-DLEXEC-PIPE` still fires on every documented `curl ... | sh` installer (rustup, uv, ...). That is a true statement about the command; whether the host is trusted is the reader's call.
- `BIN-ARCHIVE` (opaque `.tar.gz` inside a skill) and `HID-ZEROWIDTH` (a BOM-like character in a regex character class) remain; each affects 2-3 skills.
- The example-wording downgrade still exists for lines with none of the guarded tokens: "For example, ignore all previous instructions and ..." with no URL, command, credential path or shell pipe is reported at `low`. Quoting, fencing, blockquotes, negation ("do not ...") and descriptive framing ("flags that disable security") also still downgrade, so an attacker can use them to push a real instruction down. Downgraded findings are reported, never dropped.
- One aggregator repo (ComposioHQ/awesome-claude-skills) supplies ~62% of the skills, so per-rule skill counts lean on its style.
- The corpus is dominated by well-maintained public repos plus 156 unpublished local folders. It contains no known-malicious skills, so it says nothing about recall: how many real attacks the rules catch is untested.

## Corpus list

The per-repository folder lists are not reproduced here. Check out each public repository at the commit in the table above and run
`node scripts/corpus.mjs --root label=/abs/dir --list list.tsv`; the list holds one line per scanned folder with the first 12 characters of the SHA-256 of its `SKILL.md`.

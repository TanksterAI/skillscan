# Contributing

1. Open an issue before large changes so the approach can be agreed first.
2. Use Node 22.6 or newer. There are no dependencies to install.
3. Write the failing test first. For any rule that lowers or raises a severity, add a benign case and a hostile twin.
4. Run `npm test` and `npm run mutation`; every test must pass and every mutant must be killed.
5. Add a mutant to `scripts/mutation-check.mjs` for any new guard or rule, so the tests prove they depend on it.
6. If you change a rule, run `npm run corpus` on your own skill folders and report medium+high before and after.
7. Keep scanned text inert: never execute, import or fetch anything from a scanned folder.
8. Build hidden or non-ASCII characters in tests from code points, not literal escapes or pasted characters.
9. Keep the README honest: advisory, pattern-based, English-only, no claim of safety.
10. Do not put secrets, personal data or local absolute paths in any file, fixture or report.

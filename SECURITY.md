# Security policy

skillscan is an advisory scanner, not a security guarantee. It reads untrusted files, so a bug in it (for example a crash, a hang, a failure of its output escaping, or a way to make it execute scanned content) is a security issue. A rule that misses an attack or flags harmless text is a detection gap, not a vulnerability, and can be reported as an ordinary issue.

## Reporting a vulnerability

Private vulnerability reporting may not be enabled on this repository, so the first step does not depend on it:

1. Open a GitHub issue titled **Security: please contact me**, without any details: no description of the problem, no input, no proof of concept. Say only that you have a security report.
2. A maintainer will reply on the issue and arrange a private channel. Send the details there, not in the issue.

If the repository's **Security** tab shows **Report a vulnerability**, you may use that instead (Security, Advisories, Report a vulnerability). It is the secondary route, because it exists only when a maintainer has turned on private vulnerability reporting (Settings, Code security, Private vulnerability reporting). Maintainers should enable it before the repository is made public.

Please do not post details of a vulnerability in a public issue or pull request.

Include the skillscan version (`node bin/skillscan.mjs --version`), your Node version, and a minimal input folder or file that reproduces the problem, once a private channel exists.

## What to expect

Reports are handled on a best-effort basis by a small team. We will acknowledge a report when we can, work with you on a fix, and credit you in the release notes if you wish. Only the latest commit on the default branch is supported.

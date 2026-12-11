# Security policy

skillscan is an advisory scanner, not a security guarantee. It reads untrusted files, so a bug in it (for example a crash, a hang, a failure of its output escaping, or a way to make it execute scanned content) is a security issue. A rule that misses an attack or flags harmless text is a detection gap, not a vulnerability, and can be reported as an ordinary issue.

## Reporting a vulnerability

Please do not open a public issue. Open a private security advisory on this repository instead: go to the repository's **Security** tab, choose **Advisories**, then **Report a vulnerability**.

Private vulnerability reporting must be enabled on the repository (Settings, Code security, Private vulnerability reporting) when it is made public, otherwise the button above does not exist; the maintainers are responsible for turning it on before publication.

Include the skillscan version (`node bin/skillscan.mjs --version`), your Node version, and a minimal input folder or file that reproduces the problem.

## What to expect

Reports are handled on a best-effort basis by a small team. We will acknowledge a report when we can, work with you on a fix, and credit you in the release notes if you wish. Only the latest commit on the default branch is supported.

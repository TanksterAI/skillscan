# Security policy

skillscan is an advisory scanner, not a security guarantee. It reads untrusted files, so a bug in it (for example a crash, a hang, a failure of its output escaping, or a way to make it execute scanned content) is a security issue. A rule that misses an attack or flags harmless text is a detection gap, not a vulnerability, and can be reported as an ordinary issue.

## Reporting a vulnerability

Please report it privately with GitHub's private vulnerability reporting: open this repository's **Security** tab and choose **Report a vulnerability**. Only you and the maintainers can see the report.

Do not post details of a vulnerability in a public issue or pull request.

Include the skillscan version (`node bin/skillscan.mjs --version`), your Node version, and a minimal input folder or file that reproduces the problem. For the hosted Skill Scan Actor, give the URL that was scanned and what happened, and never an Apify or GitHub token.

## What to expect

Reports are handled on a best-effort basis by a small team. We will acknowledge a report when we can, work with you on a fix, and credit you in the release notes if you wish. Only the latest commit on the default branch is supported.

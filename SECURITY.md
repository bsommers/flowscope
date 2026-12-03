# Security Policy

## Reporting a vulnerability

Report vulnerabilities in Flowscope through [GitHub private vulnerability reporting](https://github.com/bsommers/flowscope/security/advisories/new).

Please include the version (`flowscope --version`), the smallest input that reproduces the issue, and whether the issue is in the scanner, a published rule, or a release binary. Do not include secrets, credentials, or source from a private repository.

## What does not belong in this repository

This repository is public. Do not commit:

- API keys, tokens, private keys, or `.env` files
- Scan output, SARIF, or file listings from any private or third-party tree
- Machine-local absolute paths

Held-out evaluation summaries under `eval/results/` are the small dataset-content-free JSON reports described in `eval/results/README.md`. Raw dumps of other codebases are gitignored.

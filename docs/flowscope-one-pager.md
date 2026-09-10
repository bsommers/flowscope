# Flowscope — One-Page Overview

*For security architects and security-focused executives. All figures below are sourced from this repository (code, `README.md`, `docs/BENCHMARK_REPORT.md`) as of 2026-09-10. Claims the project has not independently audited are labeled as such.*

## What it is

Flowscope is a static application security testing (SAST) tool, written in Rust, that traces how untrusted data moves through a codebase — from an input source (e.g., a web request parameter) to a dangerous sink (e.g., a database query, a shell command, a file write) — across function and file boundaries. It compiles to a single binary and produces SARIF v2.1.0 findings by default.

## At a glance

| | |
|---|---|
| Version | 0.3.5 |
| License | Apache-2.0 |
| Language / distribution | Rust; single compiled binary, no separate runtime required |
| Network dependency (core scan) | None — the taint-analysis engine runs entirely offline |
| Languages scanned | Python, JavaScript, TypeScript |
| Framework-aware rule models | Django, FastAPI, Flask, SQLAlchemy (Python); Express, Next.js (JS/TS) |
| Vulnerability classes covered | 15 distinct CWE IDs |
| Output formats | SARIF v2.1.0, Markdown, HTML, JSON |
| Automated test functions in repo | 384 |
| Direct compiled dependencies | 14 |
| Repository history | 67 commits, 2026-09-03 to 2026-09-10 |

## How detection works

Flowscope's core engine is a **deterministic interprocedural dataflow analysis — not a machine-learning or LLM-based classifier.** It parses source files into an intermediate representation with tree-sitter, builds a memoized summary per function describing how tainted data flows through its parameters, return value, and object state, then composes those summaries across function and file boundaries to produce a concrete, traceable path from source to sink. Given the same input, it produces the same output every time — the same findings, the same SARIF, run to run. Each finding includes the full call-chain trace (SARIF `codeFlows`), not just the location of the sink.

## Coverage

**15 CWEs:** CWE-020 (Input Validation), CWE-022 (Path Traversal), CWE-078 (OS Command Injection), CWE-079 (XSS), CWE-089 (SQL Injection), CWE-094 (Code Injection), CWE-287 (Improper Authentication), CWE-327 (Broken/Risky Cryptography), CWE-352 (CSRF), CWE-434 (Unrestricted File Upload), CWE-502 (Insecure Deserialization), CWE-601 (Open Redirect), CWE-798 (Hardcoded Credentials), CWE-862 (Missing Authorization), CWE-918 (SSRF).

**Frameworks:** Detection rules are framework-aware, not just pattern matching — e.g., recognizing an ORM's parameterized-query call versus a raw string-interpolated one, for Django, FastAPI, Flask, and SQLAlchemy (Python), and Express and Next.js (JavaScript/TypeScript).

## Performance — self-reported, from the project's own benchmark suite

`docs/BENCHMARK_REPORT.md` reports the following for Flowscope v0.3.5 scanning Python, evaluated against the project's own `bsommers/synth` test corpus plus held-out CVE data: **29 true positives, 4 false positives, 87.9% precision, 58.0% recall, 21.2ms scan latency.**

The same report also lists comparison runs for Bearer, Bandit, Semgrep, and CodeQL on the same corpus, with Flowscope showing higher precision and much lower latency than all four. **One caveat worth stating plainly: the CodeQL row in that comparison shows 0 true positives and 0 false positives — a result that most plausibly reflects a setup or configuration issue in that test run, not a genuine reflection of CodeQL's real-world detection capability.** Treat the multi-tool comparison as directional, not as a rigorous third-party evaluation; it was produced and scored by the Flowscope project itself. The 58% recall figure is also worth noting on its own: in the project's own test set, Flowscope did not detect 42% of the known vulnerabilities.

## What makes it different

- **Deterministic, not probabilistic.** The same code always produces the same finding — relevant for audit trails and CI/PR gating, where non-reproducible results undermine trust.
- **No network dependency for core scanning.** Analysis runs entirely on the local machine; source code is not sent to an external service for detection.
- **Framework-aware rules**, not purely regex/AST pattern matching, across six frameworks in two languages.
- **Single-binary distribution** — no language runtime, package manager, or build step to run it.

## In development: AI-assisted remediation (not yet merged)

An additional, optional capability is currently an open pull request (not yet on the main branch): given a finding, it extracts the minimal relevant code context, sends it to a pluggable LLM provider for a candidate patch, and then re-runs Flowscope's own deterministic scanner against the candidate in an isolated sandbox to check whether the vulnerability is actually gone — rather than trusting the model's own claim. It never writes a change to disk without explicit user confirmation. One limitation is currently documented and open: the patch-verification syntax check works for Python but not yet for JavaScript/TypeScript, so this feature should not be relied on for JS/TS remediation until that is closed.

## Project maturity

Flowscope is an early-stage, actively developed project. Its repository history spans roughly one week at the time of writing (first commit 2026-09-03) across 67 commits and 21 completed development phases. Language coverage is currently limited to Python, JavaScript, and TypeScript — there is no support today for Java, Go, C#, Ruby, or PHP. The performance figures above are self-reported and have not been independently audited.

## Bottom line

Flowscope trades breadth for verifiable depth: a small set of languages and vulnerability classes, each backed by a concrete, reproducible interprocedural dataflow trace rather than a pattern match, at a speed compatible with per-commit CI gating and with no code leaving the local environment during a scan. For teams that need SARIF findings they can trust to be identical on every run — and, once the in-development remediation feature matures, an AI-assisted fix workflow that verifies its own output before presenting it — that combination is the core value proposition. It is not, at this stage, a broad-coverage, multi-language enterprise SAST replacement.

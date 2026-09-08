# flowscope

A next-generation static analysis (SAST) scanner, aiming for real cross-module taint-tracking
capability — motivated by a real benchmark run documented in
[bsommers/synth](https://github.com/bsommers/synth).

**Status: Phase 2 implemented.** Single-function (intraprocedural) taint detection for Python,
covering 9 CWEs — see [`specs/001-single-function-taint`](./specs/001-single-function-taint/spec.md)
— plus intra-file interprocedural taint detection via function summaries — see
[`specs/004-intrafile-function-summaries`](./specs/004-intrafile-function-summaries/spec.md) —
emitting SARIF v2.1.0. Design brief for the whole roadmap: [`BETTER_SCANNER.md`](./BETTER_SCANNER.md).
Phase 3 (cross-file interprocedural taint) is spec'd in
[`specs/005-cross-file-interprocedural-taint`](./specs/005-cross-file-interprocedural-taint/spec.md)
and awaiting task breakdown.

## Building and running

```bash
cargo build --release
./target/release/flowscope scan path/to/file_or_directory.py
./target/release/flowscope scan path/to/file_or_directory.py --output findings.sarif
./target/release/flowscope --version
```

Run from the repository root (or set `FLOWSCOPE_RULES_DIR` to point elsewhere) — the detection
rules in `rules/python/` are loaded relative to the current working directory in this phase. See
[`specs/001-single-function-taint/quickstart.md`](./specs/001-single-function-taint/quickstart.md)
for a full validation walkthrough (including running against the `bsommers/synth` corpus), and
[`specs/001-single-function-taint/contracts/cli-interface.md`](./specs/001-single-function-taint/contracts/cli-interface.md)
for the exact CLI/SARIF contract.

```bash
cargo test          # 76 tests: unit (ir::cfg), integration, and contract
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Next steps

Spec Kit tooling for the next roadmap phases (`.claude/skills/speckit-*`, `.specify/`):

```text
/speckit-specify   → spec a new feature
/speckit-plan      → research.md, data-model.md, contracts/, quickstart.md
/speckit-tasks     → tasks.md
/speckit-implement → the code
```

Phase 3 ([`specs/005-cross-file-interprocedural-taint`](./specs/005-cross-file-interprocedural-taint/spec.md))
already has its spec/plan/research/contracts; `/speckit-tasks` is the next command to run for it.

## Relationship to synth

This repo is a **consumer** of [bsommers/synth](https://github.com/bsommers/synth)'s benchmark
corpus and evaluation harness, not a fork of it. Keeping the tool being benchmarked separate from
the benchmark itself is deliberate — see `BETTER_SCANNER.md` Section 2 for why.

See [`docs/BENCHMARK_REPORT.md`](./docs/BENCHMARK_REPORT.md) for full benchmark results comparing
flowscope against Semgrep and Bandit on the `synth` Python corpus, and
[`docs/ARCHITECTURAL_ANALYSIS.md`](./docs/ARCHITECTURAL_ANALYSIS.md) for a technical deep dive into
the interprocedural analysis and performance results.


## Backlog and adjacent work

- [`specs/002-capec-attack-annotation`](./specs/002-capec-attack-annotation/spec.md) — a tracked
  but unscheduled feature to annotate findings with their MITRE CAPEC/ATT&CK cross-references.
- [`specs/003-ai-remediation-coordinator`](./specs/003-ai-remediation-coordinator/spec.md) — a
  tracked but unscheduled feature to draft (never auto-apply) reviewable patches for findings,
  scoped to an isolated code-flow sub-graph and re-verified by the deterministic scanner. Distilled
  from an external proposal preserved in that directory's `PROPOSAL.md`.
- [`FUTURE_TOOLS.md`](./FUTURE_TOOLS.md) — ideas that are explicitly **out of scope** for this
  repo (e.g., runtime/behavioral ATT&CK-technique detection), tracked here rather than folded
  into flowscope's own codebase or roadmap.

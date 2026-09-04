# taintscope

A next-generation static analysis (SAST) scanner, aiming for real cross-module taint-tracking
capability — motivated by a real benchmark run documented in
[bsommers/synth](https://github.com/bsommers/synth).

**Status: Phase 1 implemented.** Single-function (intraprocedural) taint detection for Python,
covering 9 CWEs, emitting SARIF v2.1.0 — see [`specs/001-single-function-taint`](./specs/001-single-function-taint/spec.md)
for the full spec/plan/tasks trail. Design brief for the whole roadmap:
[`BETTER_SCANNER.md`](./BETTER_SCANNER.md).

## Building and running

```bash
cargo build --release
./target/release/taintscope scan path/to/file_or_directory.py
./target/release/taintscope scan path/to/file_or_directory.py --output findings.sarif
./target/release/taintscope --version
```

Run from the repository root (or set `TAINTSCOPE_RULES_DIR` to point elsewhere) — the detection
rules in `rules/python/` are loaded relative to the current working directory in this phase. See
[`specs/001-single-function-taint/quickstart.md`](./specs/001-single-function-taint/quickstart.md)
for a full validation walkthrough (including running against the `bsommers/synth` corpus), and
[`specs/001-single-function-taint/contracts/cli-interface.md`](./specs/001-single-function-taint/contracts/cli-interface.md)
for the exact CLI/SARIF contract.

```bash
cargo test          # 48 tests: unit (ir::cfg), integration, and contract
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Next steps

Spec Kit tooling for the next roadmap phases (`.claude/skills/speckit-*`, `.specify/`):

```text
/speckit-specify   → spec a new feature (e.g. Phase 2's intra-file interprocedural analysis)
/speckit-plan      → research.md, data-model.md, contracts/, quickstart.md
/speckit-tasks     → tasks.md
/speckit-implement → the code
```

## Relationship to synth

This repo is a **consumer** of [bsommers/synth](https://github.com/bsommers/synth)'s benchmark
corpus and evaluation harness, not a fork of it. Keeping the tool being benchmarked separate from
the benchmark itself is deliberate — see `BETTER_SCANNER.md` Section 2 for why.

## Backlog and adjacent work

- [`specs/002-capec-attack-annotation`](./specs/002-capec-attack-annotation/spec.md) — a tracked
  but unscheduled feature to annotate findings with their MITRE CAPEC/ATT&CK cross-references.
- [`specs/003-ai-remediation-coordinator`](./specs/003-ai-remediation-coordinator/spec.md) — a
  tracked but unscheduled feature to draft (never auto-apply) reviewable patches for findings,
  scoped to an isolated code-flow sub-graph and re-verified by the deterministic scanner. Distilled
  from an external proposal preserved in that directory's `PROPOSAL.md`.
- [`FUTURE_TOOLS.md`](./FUTURE_TOOLS.md) — ideas that are explicitly **out of scope** for this
  repo (e.g., runtime/behavioral ATT&CK-technique detection), tracked here rather than folded
  into taintscope's own codebase or roadmap.

# Performance: Phase 1 (Single-Function Taint Detection)

Satisfies constitution "Development Workflow & Quality Gates": wall-clock time and peak memory
tracked per phase, not assumed in advance (research.md #9 — no fixed numeric SLA was set for
Phase 1, so this is a baseline measurement, not a pass/fail gate).

**Method**: `cargo build --release`; each size measured with `/usr/bin/time -v` for peak
resident memory, and as the average of 20 repeated runs for wall-clock time (single runs were
too fast for `/usr/bin/time`'s own second-granularity reporting to resolve). Machine: this
session's sandbox (results will vary by hardware; the point is the *scaling shape*, not an
absolute target).

| Input size | Files | Wall-clock (avg of 20 runs) | Peak resident memory |
|---|---|---|---|
| 1 file | 1 | ~1 ms | 3.4 MB |
| 50 files | 50 | ~1 ms | 3.6 MB |
| Full synth Python corpus | 54 | ~3 ms | 3.7 MB |

**Observations**:
- Both wall-clock and memory scale sub-linearly to flat across this range — expected for
  Phase 1's scope (intraprocedural analysis per function, no cross-file/whole-repo data
  structure that would grow with corpus size per constitution Principle V).
- No regression signal here; this table exists to be *compared against* in later phases
  (Phase 2+'s function summaries, Phase 4's cross-module linking), where a superlinear jump
  would itself be a reportable finding per the constitution, not just a performance nit.
- These numbers describe `bsommers/synth`'s small, single-function-per-file corpus specifically
  — not a claim about arbitrary real-world file sizes or repository scale. Re-measure against a
  larger, more realistic corpus before drawing capacity conclusions.

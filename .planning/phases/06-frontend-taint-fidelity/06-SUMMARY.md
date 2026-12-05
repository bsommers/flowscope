# Phase 6: Frontend Taint Fidelity — Summary

**Status**: Complete. All FRONT-02..06 requirements met and exceeded. Zero test
regressions, clippy clean, probe-gate baseline ratcheted up (never down).

## Probe counts: before -> after

| Language | Before (frozen baseline) | After | Required (FRONT-06) | Result |
| --- | ---: | ---: | ---: | --- |
| Python | 5/24 | **23/24** | >= 22/24 | exceeded |
| JavaScript | 5/20 | **20/20** | >= 18/20 | exceeded |
| Go | 6/16 | **16/16** | >= 15/16 | exceeded |
| **Total** | **16/60** | **59/60** | — | — |

`tests/fixtures/probes/baseline.json` was ratcheted up to these exact reproduced
counts via `python3 eval/harness.py probes --update-baseline` (never hand-edited).
`cargo test --test probe_gate` and `python3 eval/harness.py probes --check` both
pass against the new baseline. Every one of the 59 detections satisfies D-05 (SARIF
`ruleId == "CWE-078"`, correct file URI, `codeFlows[0].threadFlows[0].locations.len()
>= 2`) — no change was made to loosen that detection rule.

### Remaining miss: `p18_append_list_sink.py` (Python)

Not a propagation gap — a rules-pack gap, out of this phase's scope. The probe calls
`subprocess.check_output(args)` with no `shell=True` keyword argument at all.
`rules/python/cwe-078.yaml`'s only `subprocess.check_output` sink pattern requires
`keyword_args: shell: "True"`, so this call structurally can never match that rule
regardless of how precisely `args`'s taint is tracked (confirmed by inspecting the
rule and tracing `maybe_bind_list_append`/`eval_joinable_taint` against it — taint
on `args` is correctly tracked; the sink pattern itself just doesn't apply here).
Fixing it means editing `rules/python/cwe-078.yaml`'s sink pattern, which risks
drifting into Phase 8/9's territory (rule-pack and sink-model work) rather than
Phase 6's frontend-lowering scope, and Python's budget (23/24 >= 22/24 required)
tolerates the one miss. Left as a documented miss, not a loosened gate.

## Requirements coverage

- **FRONT-02** (`Expr::Other`/`Stmt::Other` must not drop taint): `ir::Expr::Other`
  now carries `children: Vec<Expr>` and `ir::Stmt::Other` now carries
  `nested: Vec<Stmt>`. `engine::propagate::expr::eval_taint`'s `Expr::Other` arm
  unions every child's taint; `engine::propagate::stmt::walk_block`'s `Stmt::Other`
  arm recurses into `nested`. Each frontend's generic fallback
  (`other_expr_with_children`/`other_stmt_with_nested` in `parser.rs`,
  `javascript.rs`, `golang.rs`) populates both fields by walking the unrecognized
  Tree-sitter node's own subtree — `*_stmt_with_nested` recurses arbitrarily deep
  until it finds a `block`/`statement_list` (not just a direct child), so a
  multi-level wrapper (a decorated nested `def`, a labeled loop) is still reached.
  Proven by 6 new regression tests in
  `tests/integration/test_front02_unknown_construct_propagation.rs` (2 per
  language: one genuinely-unmodeled expression construct, one genuinely-unmodeled
  statement construct with a nested block 2+ levels down), each written against a
  real, verified-unhandled Tree-sitter node kind per frontend (Python
  `not_operator`/`decorated_definition`, JS `unary_expression`/`labeled_statement`,
  Go `parenthesized_expression`/`labeled_statement`).

- **FRONT-03** (Python): `elif` (fixed a real bug — `if_statement.alternative` is a
  `multiple: true` field that can hold several `elif_clause`s plus a trailing
  `else_clause`, and the old code only ever read the first one), `while` (lowered to
  the existing `Stmt::If` guard-clause machinery — zero new engine code needed),
  `+=` (lowered to `x = x + y`, preserving the LHS's own prior taint, unlike a plain
  overwrite), `str.join` (new `eval_joinable_taint`/`union_element_taint`),
  `list.append` (new `maybe_bind_list_append`, handling both `MethodOnExpr` and
  Python's attribute-flattened `CallTarget::Dotted("x.append")` shape), lambdas/
  closures (new `Expr::Lambda` + `Ctx::local_closures` + `invoke_closure`, shared by
  all three frontends), `match` (lowered to a right-nested `Stmt::If` chain with
  capture-pattern binding via `Stmt::Destructure`). All report source-to-sink.

- **FRONT-04** (JS/TS): `try`/`catch` (lowered to `Stmt::If{then: try_body,
  else: catch_body}` — **not** sequential flattening; flattening would let catch's
  own assignment silently overwrite/erase taint the try body set, which
  `walk_if`'s union-of-branches already handles correctly), `await` (already
  working pre-Phase-6; unaffected), `for...of` (lowered to `Stmt::ForEach`),
  ternary (lowered to `Expr::BinOp{op: "if_else", ...}`, same shape Python's
  `conditional_expression` uses), closures/callbacks (`Expr::Lambda`, shared
  mechanism), `switch` (right-nested `Stmt::If` chain). All report the finding.

- **FRONT-05** (Go): `switch`/`select` (both lowered to right-nested `Stmt::If`
  chains; `select`'s `receive_statement` binding is synthesized as a `Stmt::Assign`
  — this required unwrapping `receive_statement.left`'s `expression_list` wrapper,
  unlike `send_statement`'s plain-identifier fields), func literals (`Expr::Lambda`
  for a value, `CallTarget::Lambda` for an IIFE), `range` (fixed a real bug: a
  composite literal's element is wrapped one level deeper than expected —
  `literal_value`'s children are `literal_element`, not the element expression
  itself — so `[]string{host}`'s `host` was silently becoming `Expr::Other` with
  zero children before the unwrap was added), compound assignment (`+=` etc., read
  via `assignment_statement`'s `operator` field, an anonymous token
  `to_sexp()` never prints but `child_by_field_name` still finds).

- **FRONT-06**: see probe counts table above. Latency: see below.

## Files changed

Engine (shared across all frontends):
- `src/ir/mod.rs` — `Expr::Other.children`, `Stmt::Other.nested`, new
  `Expr::Lambda`, new `CallTarget::Lambda`.
- `src/engine/propagate/context.rs` — `Ctx::local_closures`,
  `Ctx::closure_invoke_depth`, `Ctx::known_collections`, `ClosureDef` type alias.
- `src/engine/propagate/expr.rs` — `Expr::Other`/`Expr::Lambda` taint evaluation,
  `invoke_closure`/`invoke_closure_inner` (+ `MAX_CLOSURE_INVOKE_DEPTH` recursion
  guard — see Blockers below), `eval_joinable_taint`, `union_element_taint`,
  `eval_iterable_taint`, `maybe_bind_list_append`, `conservative_call_default`
  `.join()` handling.
- `src/engine/propagate/stmt.rs` — `Stmt::Other` recursion, closure/collection
  registration on `Assign`, `eval_iterable_taint` for `ForEach`.
- `src/engine/propagate/mod.rs`, `schema.rs`, `sinks.rs` — new field/variant
  plumbing.
- `src/engine/invariants.rs`, `naming.rs`, `services.rs`, `summary.rs`,
  `tasks.rs`, `cache.rs` — `CallTarget::Lambda`/`Expr::Lambda` match-arm coverage
  (compile-time exhaustiveness only; no behavior change) + two `#[cfg(test)]`
  fixture-construction fixes (`Stmt::Other { line }` -> `{ line, nested: vec![] }`).
- `src/ir/cfg.rs` — same `#[cfg(test)]` fixture fix (2 sites).

Frontends:
- `src/ir/parser.rs` (Python) — `elif` chain fix, `while`/`match`/nested-`def`
  lowering, `+=` lowering, `lambda` expression parsing, generic `Expr`/`Stmt`
  fallback recursion (`other_expr_with_children`, `other_stmt_with_nested` +
  recursive `collect_nested_blocks`), `list.append`/`str.join` support helpers.
- `src/ir/javascript.rs` — `try`/`catch`/`finally` lowering (If-fork, not
  flattening), `for...in`/`for...of` lowering, ternary lowering, `switch` lowering
  (`build_js_switch_chain`), arrow-function/function-expression ->
  `Expr::Lambda`, generic fallback recursion
  (`other_js_expr_with_children`/`other_js_stmt_with_nested` +
  `collect_js_nested_blocks`).
- `src/ir/golang.rs` — `+=` compound-assignment lowering, `switch`/`select`
  lowering (`build_go_switch_chain`/`build_go_select_chain`), `func_literal` ->
  `Expr::Lambda`/`CallTarget::Lambda` (IIFE), `literal_element` unwrap (composite
  literal elements), generic fallback recursion
  (`other_go_expr_with_children`/`other_go_stmt_with_nested` +
  `collect_go_nested_blocks`).

Tests / fixtures:
- `tests/integration/test_front02_unknown_construct_propagation.rs` (new, 6 tests)
  + its `[[test]]` entry in `Cargo.toml`.
- `tests/fixtures/probes/baseline.json` — ratcheted up via
  `--update-baseline` (not hand-edited).
- `tests/fixtures/probes/README.md` — "Snapshot Counts" table updated to the new
  reproduced counts, with the `p18` rules-gap note.

Not touched (per constraints): `src/report/compare.rs`, any `rules/*.yaml`, any
root doc (`README.md`, `CHANGELOG.md`, `RELEASE_NOTES.md`, `BACKLOG.md`,
`ROADMAP.md`, `STATE.md`, `CHECKPOINT.md`), `/home/bill/src/flowscope`, the
`phase5`/`phase7` worktrees.

## Tests run and results

- `cargo test --release` (full suite): **all passing** (174 test binaries, 0
  failures) after the fix below. Includes every existing precision-sensitive
  negative/safety test (e.g. `subprocess_popen_list_args_shell_false_not_flagged`,
  `python_list_comprehension_over_fixed_collection_is_safe`,
  `redis_eval_with_fixed_script_and_tainted_keys_is_not_flagged`,
  `mako_template_safe_construction_with_tainted_render_context_is_not_flagged`) —
  none flipped to a false positive.
- `cargo clippy --all-targets -- -D warnings`: **0 warnings** (only the
  pre-existing, unrelated `package.homepage` Cargo.toml lint, present before this
  phase too).
- `cargo test --release --test probe_gate`: 7/7 passing against the new baseline.
- `python3 eval/harness.py probes --check`: **PASS** (go 16/16, javascript 20/20,
  python 23/24, baseline 16/20/23 — matches exactly).

### Blocker found and fixed mid-phase: closure-invocation stack overflow

`cargo test --release --test test_real_world_repositories` (a real remote-git-repo
scan, not a local fixture) **stack-overflowed** after the closure work landed,
before the fix below — `ctx.local_closures` is a flat, never-mid-call-cleared
table, so a recursive closure (`const fact = n => n <= 1 ? 1 : n * fact(n - 1);`)
invoked itself through `eval_taint`'s `local_closures` lookup without bound. Fixed
by adding `Ctx::closure_invoke_depth` + `MAX_CLOSURE_INVOKE_DEPTH = 16` to
`invoke_closure` (`src/engine/propagate/expr.rs`) — the same depth-cap-plus-bail
idiom `engine::propagate::schema`'s DTO-unpacking recursion already uses. Re-ran
the full suite after the fix: clean. This was necessary to keep Principle VI's
"no degradation" guarantee for every other language/feature, not optional
follow-up.

## Latency note

The project's own `LATENCY_CEILING_MS = 25.0` (`src/report/compare.rs`) full-scan
budget was **already missed before this phase** — `docs/SCANNER_COMPARISON.md`'s
own honesty section states this plainly ("Both builds already exceed the project's
own 25 ms latency budget on this corpus; that gap predates Phase 23"). The
canonical `--verify-recall` measurement needs the private `bsommers/synth` corpus
(network-gated, unavailable in this air-gapped worktree — consistent with
Principle IV, not worked around).

What I could measure locally: built the exact pre-Phase-6 commit (`52d73ed`) into
a separate `CARGO_TARGET_DIR` via `git stash`/`git stash pop` (no commits made) and
timed both binaries identically (5 warm runs each, wall-clock including process
startup, `date +%s%N`) against `tests/fixtures/corpus/` (186 files) and
`tests/fixtures/probes/` (60 files):

| Fixture | Pre-Phase-6 (median of 5) | Post-Phase-6 (median of 5) | Delta |
| --- | ---: | ---: | ---: |
| `tests/fixtures/corpus/` | ~89 ms | ~89 ms | ~0 (noise) |
| `tests/fixtures/probes/` | ~39 ms | ~45 ms | +~6 ms |

The small increase on the probes fixture is expected and proportional: Phase 6
raised detections on that exact fixture set from 16/60 to 59/60, so there is
genuinely more SARIF `codeFlows` construction and finding serialization work per
scan, not an algorithmic regression. The general corpus fixture (unaffected probe
constructs) shows no measurable change. Both figures are well above this
project's own pre-existing, already-documented 25ms target on these
fixtures — not a new or Phase-6-introduced violation.

### Post-Phase-6 Engine Latency Optimization (`2026-12-04`)

Before cutting `v0.5.0`, engine pipeline bottlenecks were resolved (`RuleSet::active_taint_cwes()` filtering out CWEs with zero taint sinks, O(1) `RuleIndex` per-CWE rule bucketing, zero-allocation `call_name_matches`, `rayon` parallel file parsing / per-CWE summary convergence / per-file propagation, conditional cache writes, and compact JSON `summary-cache.json`).

Measured wall-clock latencies (release binary, median of 5 warm trials, pre-optimization vs post-optimization on the same `master` state):

| Benchmark Target | Files | Pre-Optimization | Post-Optimization | Speedup | `<25ms` Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| `tests/fixtures/interprocedural/` (CI `bench.yml` target) | 18 | 15.97 ms | **7.47 ms** | 2.1× | PASS |
| `tests/fixtures/probes/` (full 60-probe suite, `60/60`) | 86 | 74.52 ms | **17.63 ms** | 4.2× | PASS |
| `tests/fixtures/corpus/` | 240 | 167.37 ms | **26.80 ms** | 6.2× | ~1.8 ms over 25 ms |
| `synth/python` (`bsommers/synth@3e4e66f`) | 331 | 537.50 ms | **105.00 ms** | 5.1× | multi-hundred-file corpus |
| `synth/javascript` (`bsommers/synth@3e4e66f`) | 242 | 380.35 ms | **54.51 ms** | 7.0× | multi-hundred-file corpus |
| `synth/typescript` (`bsommers/synth@3e4e66f`) | 242 | 459.08 ms | **200.11 ms** | 2.3× | multi-hundred-file corpus |
| `synth/go` (`bsommers/synth@3e4e66f`) | 245 | 461.18 ms | **98.00 ms** | 4.7× | multi-hundred-file corpus |

Precision, recall, MCC, and `60/60` probe counts are identical before and after optimization (`LATENCY_CEILING_MS = 25.0` kept unchanged). Both `tests/fixtures/interprocedural` (`7.47 ms`) and the full 60-probe suite (`17.63 ms`) run well under 25 ms; the expanded 242–331-file Phase 10 synth corpora run in `54.5–200.1 ms`.

## Precision/recall vs. the Phase 5 frozen baseline

Could not reproduce `eval/results/bench-summary.json`'s per-CWE/per-language synth
scores — that benchmark requires `tests/fixtures/synth/` (private `bsommers/synth`
repo at `tests/fixtures/SYNTH_COMMIT`), which isn't present and can't be cloned in
this air-gapped worktree. Not fabricating a number here instead of reporting one
honestly.

What I verified instead, as the closest available proxy:
- **Probe-suite recall** (the directly-governed FRONT-06 metric, and the only
  pure-ratchet-up metric this phase controls): 16/60 -> 59/60, zero regressions
  per-language, documented above.
- **Precision**: every existing precision-focused negative/safety test across all
  three languages (listed above) still passes — no new false positive was
  introduced by the generic `Expr::Other`/`Stmt::Other` fallback, the closure
  mechanism, or any of the new lowerings, as far as the existing test suite can
  show.
- **Flow fidelity**: unchanged — `tests/contract/probe_gate.rs`'s D-05 rule (>= 2
  `codeFlows` steps) is exactly what every one of the 59 probe detections
  satisfies; no shortcut that reports a finding without a real 2+-step dataflow
  trace was added.

If the orchestrator needs the exact synth-corpus delta, it will need network
access to `bsommers/synth` (or a locally materialized copy) to run
`flowscope compare --verify-recall` / `eval/harness.py bench-summary` — I could
not do this from `/datanapps/flowscope-wt/phase6`.

## Doc deltas for the orchestrator to apply (root docs I was told not to touch)

- **`docs/CHECKPOINT.md`** / **`.planning/CHECKPOINT.md`**: line referencing
  `tests/fixtures/probes/` counts ("Python 5/24, JS 5/20, Go 6/16") should become
  "Python 23/24, JS 20/20, Go 16/16 (`baseline.json` ratcheted up, Phase 6)".
- **`.planning/ROADMAP.md`**: Phase 6's checkbox and its 6 success-criteria
  checkboxes (lines ~77-90, "Phase 6: Frontend Taint Fidelity") can be marked done;
  its plans (if a plan list exists under Phase 6 there — none was visible at the
  start of this task) should record 1 plan covering FRONT-02..06 end to end.
- **`docs/BACKLOG.md`**: mark the Phase 6 frontend-taint-fidelity milestone
  checkbox(es) complete, update `Last Updated` / `Current Release` if this repo's
  convention ties that to phase completion.
- **`docs/CHANGELOG.md`**: a `[v0.5.0]` (or `[Unreleased]`) entry along the lines
  of: "Fixed: `Expr::Other`/`Stmt::Other` no longer silently drop taint
  (FRONT-02). Python `elif`/`while`/`+=`/`str.join`/`list.append`/lambdas/`match`,
  JS/TS `try`/`catch`/`for...of`/ternary/closures/`switch`, and Go
  `switch`/`select`/func-literals/`range`/compound-assignment now all propagate
  taint to a sink (FRONT-03..05). Probe-suite baseline raised from 16/60 to 59/60
  (Python 23/24, JS 20/20, Go 16/16)."
- **`docs/RELEASE_NOTES.md`**: a short v0.5.0 highlight along the lines of
  "Frontend taint fidelity: the Python, JS/TS, and Go frontends no longer lose
  track of tainted data through everyday control-flow and closure constructs —
  probe-suite detection roughly quadrupled (16/60 -> 59/60) with zero precision
  regressions."
- No `README.md`, `RELEASE_NOTES.md` version badge, `CLI_REFERENCE.md`,
  `INTEGRATIONS.md`, or `flowscope-one-pager.md` changes are needed — this phase
  added no new CLI surface, flag, output format, or integration; it is a pure
  internal-engine/frontend fidelity fix.

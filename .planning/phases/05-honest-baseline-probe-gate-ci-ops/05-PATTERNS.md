# Phase 5: Honest Baseline, Probe Gate & CI Ops - Pattern Map

**Mapped:** 2026-11-17
**Files analyzed:** 14
**Analogs found:** 13 / 14

All analogs are git-tracked (verified via `git ls-files`). `tests/fixtures/synth/` is a gitignored clone; never cite it (use `tests/fixtures/corpus/` instead).

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match |
|---|---|---|---|---|
| `tests/fixtures/probes/{python,javascript,go}/*` (60 files) | fixture | file-I/O | `tests/fixtures/corpus/go/cwe-078-os-command-injection/vuln_variant_1.go` (and python/js siblings) | role-match |
| `tests/fixtures/probes/baseline.json` | config | batch | none (see below); format mirrors `tests/fixtures/SYNTH_COMMIT` (pinned committed fixture metadata) | partial |
| `tests/contract/probe_gate.rs` + `[[test]]` entry in `Cargo.toml` | test | request-response (scan, parse SARIF) | `tests/contract/codeflows_shape.rs` + `tests/common/mod.rs` | exact |
| `eval/probes.py` (probe scoring, `--update-baseline`) | utility | batch/transform | `eval/power.py` (+ `_power` in `eval/harness.py`) | role-match |
| `eval/bench_render.py` (JSON summary + marker renderer, `--check`) | utility | transform | `eval/report.py`, `eval/power.py` render fns | role-match |
| `eval/harness.py` (modify: new subcommands) | controller (CLI) | request-response | itself, lines 61-92, 105-132, 227-239 | exact |
| `eval/tests/test_probes.py`, `test_bench_render.py` | test | transform | `eval/tests/test_power.py` | exact |
| synth per-language P/R rescoring script (D-08) | utility | batch | `scripts/run_benchmark.sh` jq blocks (lines ~47-70) and `eval/metrics.py` | role-match |
| `scripts/check_planning_sync.sh` (BASE-04) | utility | batch | `scripts/check_version_sync.sh` | exact |
| `.github/workflows/bench.yml` (modify: fork-skip) + new probe-gate job | config | event-driven | `bench.yml` lines 47-60; `flowscope-scan.yml` for job skeleton | exact |
| `README.md`, `docs/BENCHMARK_REPORT.md` (marker blocks, badge qualification) | docs | transform | README badges lines 20-24 | partial |
| `eval/data/*.jsonl` relabel + `eval/README.md` | docs/data | file-I/O | existing files | n/a |
| `docs/BACKLOG.md`, `docs/CHANGELOG.md`, `.planning/CHECKPOINT.md` | docs | n/a | in-place edits | n/a |
| `docs/` divergence doc (reported 25/60 vs reproduced) | docs | n/a | `docs/NEXT_MILESTONE_INPUT_PLAN.md` | n/a |

## Pattern Assignments

### `tests/contract/probe_gate.rs` (test, request-response)

**Analog:** `tests/contract/codeflows_shape.rs`, `tests/common/mod.rs`

**Registration** (`Cargo.toml` ~lines 112-115; tests are not auto-discovered, every one has a `[[test]]`):
```toml
[[test]]
name = "codeflows_shape"
path = "tests/contract/codeflows_shape.rs"
```

**Imports/helper reuse** (`tests/contract/test_benchmark_scoring_gate.rs:12-16`):
```rust
#[path = "../common/mod.rs"]
mod common;
use common::run_scan;   // run_scan(&[&Path]) -> ScanOutcome{sarif,stderr,exit_code}; repo_root()
```
`run_scan` (common/mod.rs:39-65) uses `env!("CARGO_BIN_EXE_flowscope")` and parses stdout as SARIF.

**Detection check, D-05** (codeflows_shape.rs:14-33), adapt to per-probe file:
```rust
let finding = outcome.sarif["runs"][0]["results"].as_array().unwrap()
    .iter().find(|r| r["ruleId"] == "CWE-078")...;
let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"].as_array().unwrap();
// locations.len() >= 2 (source + sink); step["location"]["physicalLocation"]["region"]["startLine"]
```
Also match the finding's `locations[0].physicalLocation.artifactLocation.uri` to the probe file (see `gold_sarif` in test_benchmark_scoring_gate.rs:19-33 for the uri shape). Baseline loading: `serde_json` (already a dependency). Gate: fail if detected < baseline per language; print a "baseline is stale" warning if greater.

### `eval/harness.py` (modify) and `eval/probes.py` / `eval/bench_render.py` (new)

**Subcommand pattern** (harness.py:75-83, 105-119, 227-237):
```python
power_parser = subparsers.add_parser("power")
power_parser.add_argument("--report", required=True, ...)
power_parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
power_parser.add_argument("--out", default=None)
...
def _power(args) -> int:
    try:
        analysis = power_module.analyze_report(...)
    except (OSError, ValueError) as e:
        print(f"error: ...: {e}", file=sys.stderr); return 1
    text = json.dumps(analysis, indent=2, sort_keys=True) + "\n"
    _emit(text, args.out)
    return 1 if args.fail_on_underpowered and ... else 0
# main(): if args.command == "power": return _power(args)
```
New subcommands (suggested `probes`, `bench-summary`, `bench-render`) follow this: `--check` / `--update-baseline` as `store_true` flags returning exit code 1 on drift. Imports are flat (`import power as power_module`); stdlib only (pyproject.toml comment, ADR 0004). No third-party deps.

### `eval/tests/test_probes.py` etc. (test)

**Analog:** `eval/tests/test_power.py` — plain pytest functions, flat imports (`import harness`, `import power`), pytest `pythonpath=["."]`, tests invoke `harness.main([...])` for CLI.

### `scripts/check_planning_sync.sh` (utility, batch)

**Analog:** `scripts/check_version_sync.sh` (lines 1-50)
```bash
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "${REPO_ROOT}"
CHECKS=( "file|extended regex" ... )
FAILED=0
for entry in "${CHECKS[@]}"; do
  file="${entry%%|*}"; pattern="${entry#*|}"
  if ! grep -Eq -- "${pattern}" "${file}"; then echo "MISMATCH: ..."; FAILED=1; fi
done
```
Apply to ROADMAP.md, STATE.md, `.planning/CHECKPOINT.md`, `docs/BACKLOG.md` (shipped v0.4.4-v0.4.6 + in-progress v0.5.0). Note BACKLOG has `**Current Release**: \`v0.4.6\`` already checked by version sync. Alternative: pytest under `eval/tests`.

### `.github/workflows/bench.yml` (modify) and new probe-gate job

**Current hard-fail to soften** (bench.yml ~line 50-56):
```yaml
if [ -z "${SYNTH_TOKEN}" ]; then
  echo "::error::SYNTH_TOKEN secret is not set; ..."
  exit 1
fi
```
Change to `::notice::` + skip: expose a step output (e.g. `echo "have_synth=false" >> "$GITHUB_OUTPUT"`) and add `if: steps.<id>.outputs.have_synth == 'true'` to synth-dependent steps (clone, audit_compilation).

**Job skeleton** (bench.yml 1-34, 22-30): `runs-on: [self-hosted, linux, vm]`, `actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, `actions/setup-python@v5` 3.11, `concurrency` group, `paths-ignore: ['**.md','docs/**']` (note: new job must NOT ignore `tests/fixtures/probes/**`; md ignore is fine). The probe job: `cargo test --test probe_gate`, plus `python eval/harness.py bench-render --check` (docs drift guard) and `scripts/check_planning_sync.sh`. Since `paths-ignore` skips md-only pushes, the render `--check` for README/docs changes may need its own workflow without paths-ignore.

### README / BENCHMARK_REPORT marker blocks

Badges at `README.md:22-24` (Precision 87.9% line 23, Flow Fidelity 100% line 24, both link to docs/BENCHMARK_REPORT.md). Wrap the Precision badge in `<!-- bench:begin precision -->` / `<!-- bench:end -->`; relabel to `Synth Precision`; qualify Flow Fidelity as synth-corpus. Renderer: regex replace between markers; `--check` regenerates in memory and diffs.

## Shared Patterns

### Compare/score semantics (read-only reference)
`src/report/compare.rs` (`score_against_gold`, rule_id + uri match, line tolerance, consume-once); mirrors `tests/fixtures/synth/tools/evaluate_scanner.py` (synth is gitignored; do not cite). Shared matching rule unification is Phase 7; Phase 5 only re-derives numbers.

### Metrics
`eval/metrics.py` (MCC, counts), `eval/power.py` (Wilson interval, `analyze_report`), `eval/report.py` (`read_report`). Reuse, do not reimplement; `eval/tests/test_power.py` already pins published CIs from docs/BENCHMARK_REPORT.md.

### CLI-output determinism
SARIF is deterministic; sort keys (`json.dumps(..., indent=2, sort_keys=True) + "\n"`) in all emitted JSON for clean `--check` diffs.

## No Analog Found

| File | Role | Reason |
|---|---|---|
| `tests/fixtures/probes/baseline.json` | config | No committed baseline/ratchet file exists; use per-language `{ "python": N, "javascript": N, "go": N }` plus a probe manifest. |
| Probe sources for Python 24 / JS 20 / Go 16 | fixture | Authored fresh (D-02); structure per probe: source (Flask `request.args` / Express `req.query` / `net/http` `r.URL.Query()`) -> `subprocess`/`child_process`/`exec.Command` sink. Copy sink/source idioms from `tests/fixtures/corpus/{python,go,javascript}/cwe-078-os-command-injection/vuln_variant_1.*`. Note: check `ls tests/fixtures/corpus/` for JS dir presence. |

## Metadata

**Analog search scope:** `tests/`, `eval/`, `scripts/`, `.github/workflows/`, `Cargo.toml`, `README.md`
**Pattern extraction date:** 2026-11-17

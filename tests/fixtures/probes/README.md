# Frontend Taint-Fidelity Probes (`FRONT-01`)

This directory holds minimal, single-construct taint-fidelity probes used by the
Rust CI gate (`tests/contract/probe_gate.rs`) and the evaluation harness
(`python3 eval/harness.py probes`).

## Layout

```
tests/fixtures/probes/
  baseline.json
  README.md
  python/pNN_<construct>.py
  javascript/pNN_<construct>.js
  go/pNN_<construct>.go
```

Each probe tests **one** language construct carrying taint from a framework
source (`Flask request.args`, `Express req.query`, `net/http r.URL.Query`) to an
OS command injection sink (`CWE-078`).

**Important:** Probe files are intentionally vulnerable test inputs. They are
parsed/scanned statically by `flowscope` and **never executed**. Do not include
inline-suppression keywords in probe comments.

## Detection Rule (D-05)

A probe counts as **detected** only when scanning that file individually
produces a SARIF result where:

1. `ruleId == "CWE-078"`
2. `locations[0].physicalLocation.artifactLocation.uri` ends with that probe's file name
3. `codeFlows[0].threadFlows[0].locations` has **at least 2 steps**

## Zero-Tolerance Ratchet (D-06)

- **Drop below baseline:** `cargo test --test probe_gate` and
  `python3 eval/harness.py probes --check` **fail**.
- **Above baseline:** Both pass and emit a `baseline is stale` warning.
- **Ratcheting:** Neither the Rust test nor `--check` ever modifies
  `baseline.json`. After an intentional engine improvement, update the frozen
  baseline deliberately and commit it in the same PR:

```bash
python3 eval/harness.py probes --update-baseline
```

## Snapshot Counts (2026-12-01, Phase 6 — Frontend Taint Fidelity)

> Dated snapshot of the frozen baseline in `baseline.json` (which remains authoritative).

| Language | Detected | Total |
| --- | ---: | ---: |
| Python | 23 | 24 |
| JavaScript | 20 | 20 |
| Go | 16 | 16 |
| **Total** | **59** | **60** |

Python's one remaining miss, `p18_append_list_sink.py`, is a rules-pack gap, not a
propagation gap: `rules/python/cwe-078.yaml`'s `subprocess.check_output` sink pattern
requires `shell: "True"` as a keyword argument, and this probe calls
`check_output(args)` with no `shell=True` at all, so it can never match regardless of
how precisely `args`'s taint is tracked. Left as a documented miss rather than
loosening that sink pattern (out of this phase's scope — see
`.planning/phases/06-frontend-taint-fidelity/06-SUMMARY.md`).

## Construct Table

### Python (24) — Flask `request.args` → `subprocess.check_output`

| Probe | Construct |
| --- | --- |
| `p01_control_concat.py` | Baseline string concatenation (`+`) |
| `p02_control_fstring.py` | Baseline f-string interpolation |
| `p03_control_format.py` | Baseline `str.format()` |
| `p04_elif_assign.py` | `if` / `elif` / `else` assigning command in `elif` |
| `p05_elif_second_branch.py` | `if` / `elif` / `elif` / `else` assigning in second `elif` |
| `p06_elif_sink_in_body.py` | Sink call directly inside `elif` body |
| `p07_while_assign.py` | `while` loop assigning command variable |
| `p08_while_sink_in_body.py` | Sink call inside `while` body with `break` |
| `p09_while_loop_var.py` | `while` loop reading and clearing tainted loop variable |
| `p10_augassign_append_str.py` | Augmented assignment `cmd += host` |
| `p11_augassign_two_step.py` | Two-step augmented assignment (`cmd += prefix; cmd += host`) |
| `p12_augassign_tainted_lhs.py` | Augmented assignment on tainted LHS (`arg += suffix`) |
| `p13_join_list_literal.py` | `" ".join([...])` on inline list literal |
| `p14_join_variable_list.py` | `" ".join(parts)` on list variable |
| `p15_join_single_element.py` | `"".join([host])` single-element join |
| `p16_append_then_join.py` | `parts.append(host)` followed by `" ".join(parts)` |
| `p17_append_twice.py` | Empty list with two `.append()` calls then `join` |
| `p18_append_list_sink.py` | `args.append(host)` passed directly to `subprocess.check_output(args)` |
| `p19_lambda_param.py` | `lambda h: ...` called with `host` |
| `p20_lambda_capture.py` | `lambda: ...` capturing `host` from enclosing scope |
| `p21_nested_def_closure.py` | Nested `def build():` capturing `host` |
| `p22_match_wildcard_branch.py` | `match`/`case` assigning in wildcard `case _:` |
| `p23_match_capture_subject.py` | `match host:` binding `case other:` |
| `p24_match_sink_in_case.py` | `match`/`case` with sink call directly in `case` |

### JavaScript (20) — Express `req.query` → `child_process.exec`

| Probe | Construct |
| --- | --- |
| `p01_control_concat.js` | Baseline string concatenation (`+`) |
| `p02_control_template.js` | Baseline template literal (`` `...${host}` ``) |
| `p03_try_assign.js` | `try`/`catch` assigning command in `try` block |
| `p04_try_sink_in_try.js` | Sink call directly inside `try` block |
| `p05_catch_sink.js` | Sink call inside `catch` block |
| `p06_await_assign.js` | `await Promise.resolve(...)` assigning command |
| `p07_await_source.js` | `await Promise.resolve(req.query.host)` on source |
| `p08_await_helper.js` | `await` on local `async function` helper |
| `p09_forof_literal_array.js` | `for (const h of [host])` with sink in loop |
| `p10_forof_accumulate.js` | `for...of` accumulating `cmd = cmd + p` |
| `p11_forof_source_collection.js` | `for (const h of req.query.hosts)` over source collection |
| `p12_ternary_assign.js` | Ternary `cond ? tainted : const` assigned to `cmd` |
| `p13_ternary_alternate.js` | Ternary `cond ? const : tainted` in alternate branch |
| `p14_ternary_as_argument.js` | Ternary expression passed directly as `exec(...)` argument |
| `p15_callback_foreach.js` | `[host].forEach((h) => exec(...))` |
| `p16_closure_capture.js` | Arrow closure `() => exec(... + host)` |
| `p17_callback_param.js` | Local higher-order `withHost(cb)` passing source to callback |
| `p18_switch_assign.js` | `switch (mode)` assigning command in `default` |
| `p19_switch_sink_in_case.js` | `switch` with sink call inside `case` |
| `p20_switch_on_source.js` | `switch (host)` assigning tainted command in `default` |

### Go (16) — `net/http` `r.URL.Query` → `os/exec.Command`

| Probe | Construct |
| --- | --- |
| `p01_control_concat.go` | Baseline string concatenation (`+`) |
| `p02_control_sprintf.go` | Baseline `fmt.Sprintf` |
| `p03_switch_assign.go` | `switch mode` assigning command in `default` |
| `p04_switch_tagless.go` | Tagless `switch { case ...: }` assigning command |
| `p05_switch_sink_in_case.go` | `switch` with sink call inside `case` |
| `p06_select_receive.go` | `select { case h := <-ch: ... }` channel receive |
| `p07_select_default_sink.go` | `select` with sink call inside `default` |
| `p08_funclit_immediate.go` | Immediately invoked `func(h string) string { ... }(host)` |
| `p09_funclit_closure.go` | Closure `func() string` capturing `host` |
| `p10_funclit_sink.go` | Closure `func(c string)` containing sink |
| `p11_range_literal_slice.go` | `for _, h := range []string{host}` with sink |
| `p12_range_accumulate.go` | `for...range` accumulating `cmd = cmd + p` |
| `p13_range_query_values.go` | `for _, h := range r.URL.Query()["host"]` |
| `p14_compound_append_str.go` | Compound assignment `cmd += host` |
| `p15_compound_two_step.go` | Two-step compound assignment (`cmd += prefix; cmd += host`) |
| `p16_compound_tainted_lhs.go` | Compound assignment on tainted LHS (`arg += suffix`) |

# FlowScope Evaluation Improvement Plan (`synth_python.jsonl`)

**Created:** 2026-11-18  
**Sources:**
- Metrics JSON: [`test-framework/eval/results/results_report_metrics.json`](../../test-framework/eval/results/results_report_metrics.json)
- Benchmark Report: [`test-framework/reports/results_report.md`](../../test-framework/reports/results_report.md)
- Dataset: `synth_python.jsonl` — `304` samples (`176` positive / `128` negative; `57.9%` positive prevalence)
- Runner: [`test-framework/eval/runners/flowscope_runner.py`](../../test-framework/eval/runners/flowscope_runner.py)

---

## 1. Executive Summary & Observed Baseline

On `synth_python.jsonl` (`seed=42`), `flowscope (none)` outperforms the regex/AST baseline by **+0.198 MCC** (`0.521` vs. `0.323`, McNemar `p = 5.826e-06`) and **+0.247 Line IoU** (`0.597` vs. `0.349`). However, the evaluation exposes five concrete engineering bottlenecks that cap overall MCC at `0.521` and threaten production precision under realistic `1–5%` positive base rates:

| Run / Variant | MCC (95% CI) | PR-AUC | F1 | FPR (↓) | Line IoU | Recall@5 | ΔMCC vs. Clean | Latency (ms/func) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `flowscope (none)` — clean | **0.521** `[0.433, 0.612]` | **0.770** | **0.752** | 0.141 | **0.597** | 0.365 | — | 10.7 |
| `flowscope (none)` — `rename` | 0.462 `[0.366, 0.551]` | 0.746 | 0.678 | 0.102 | 0.494 | 0.341 | **-0.059** | 10.7 |
| `flowscope (none)` — `strip_comments` | 0.521 `[0.433, 0.612]` | 0.770 | 0.752 | 0.141 | 0.438 | 0.365 | 0.000 | 10.2 |
| `flowscope (none)` — `dead_code` | 0.521 `[0.433, 0.612]` | 0.770 | 0.752 | 0.141 | 0.011 | 0.365 | 0.000 | 10.5 |
| `flowscope (ablate_call_graph)` — clean | 0.366 `[0.276, 0.467]` | 0.702 | 0.612 | 0.133 | 0.438 | 0.341 | — | 9.8 |
| `flowscope (ablate_call_graph)` — `rename` | 0.343 `[0.253, 0.436]` | 0.690 | 0.548 | 0.094 | 0.364 | 0.332 | -0.023 | 9.4 |
| `flowscope (ablate_comments)` — clean | 0.521 `[0.433, 0.612]` | 0.770 | 0.752 | 0.141 | 0.597 | 0.365 | — | 10.2 |
| `baseline (none)` — clean | 0.323 `[0.237, 0.414]` | 0.736 | 0.525 | **0.094** | 0.349 | **0.387** | — | 0.1 |

**Clean confusion matrix (`flowscope (none)`):** `TP = 117`, `FP = 18`, `TN = 110`, `FN = 59` (`Precision = 0.867`, `Recall = 0.665`).

---

## 2. Diagnostic Analysis Grounded in Observed Metrics & Architecture

### 2.1 Interprocedural Call-Graph Lift (`0.521` vs. `0.366`)
- Disabling summary composition via `--work-budget 0` (`ablate_call_graph`) drops MCC by **-0.155** (`0.521 -> 0.366`), F1 by **-0.141** (`0.752 -> 0.612`), Recall by **-0.182** (`0.665 -> 0.483`), and Line IoU by **-0.159** (`0.597 -> 0.438`).
- Statistically, FlowScope's advantage over `baseline (none)` vanishes without call-graph summaries: McNemar `p` shifts from `5.826e-06` (`67 / 23` discordant) to `0.1983` (`50 / 37` discordant, non-significant).
- Across predictions, `ablate_call_graph` causes **33 prediction flips** (`32` `TP -> FN`, `1` `FP -> TN`), concentrated in `synth/python` (`17`) and `synth/async-python` (`10`).
- **Architectural cause:** In [`src/engine/summary.rs`](../src/engine/summary.rs#L383-L400), `work_budget == 0` causes `work_used > effective_budget` on the first function, leaving all `FunctionSummary` records empty. Because [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L479) suppresses direct findings in `_`-prefixed helpers (`if !ctx.func_name.starts_with('_')`), callers lose visibility into both callee sinks and callee return-taint composition.
- **Hidden gap inside interprocedural propagation:** In [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L270), `check_sinks_in_expr` gates summary composition on `if !sink_is_return_value(ctx.world.rules, ctx.cwe_id)`. Because [`rules/python/cwe-079.yaml`](../rules/python/cwe-079.yaml#L39-L59) declares `return_value: true` alongside `call: response.write` and `call: write`, **interprocedural sink-summary composition is silently disabled for all `CWE-079` call sinks** (causing FNs such as `handle_greet_request -> _dispatch_content -> _emit_html -> writer.write(...)`).

### 2.2 Identifier Alpha-Renaming Fragility (`ΔMCC = -0.059`)
- Under `rename`, `flowscope (none)` loses **-0.059 MCC** (`0.521 -> 0.462`), **-0.074 F1** (`0.752 -> 0.678`), and **-0.102 Line IoU** (`0.597 -> 0.494`).
- Exactly **25 predictions flip from `1 -> 0`** (`20` TPs lost, `5` FPs dropped — lowering FPR from `0.141` to `0.102` while hurting MCC):
  - **21 / 25 flips are `CWE-089`:** [`rules/python/cwe-089.yaml`](../rules/python/cwe-089.yaml#L24) defines `call: cursor.execute`, and [`rules/python/sqlalchemy.yaml`](../rules/python/sqlalchemy.yaml#L19-L41) defines `session.execute`, `conn.execute`, `connection.execute`, `engine.execute`. In [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L75-L95), `call_name_matches` matches literal dotted strings (`call == name` or `name.ends_with(".{call}")`). When [`renamer.py`](../../test-framework/eval/perturbations/renamer.py) renames local variables `cursor` or `conn` to `var_N`, `var_N.execute(...)` fails to match! This same literal-receiver fragility exists in [`rules/python/templates.yaml`](../rules/python/templates.yaml) (`env.from_string`, `environment.from_string`, `jinja_env.from_string`), [`rules/python/nosql.yaml`](../rules/python/nosql.yaml) (`collection.find*`, `db.command`, `redis_client.eval`), [`rules/python/cwe-079.yaml`](../rules/python/cwe-079.yaml) (`response.write`), and [`rules/python/ldap.yaml`](../rules/python/ldap.yaml) (`conn.search`, `connection.search`, `ldap_connection.search`). It also causes clean FNs whenever a developer names a cursor `cur` (`cur = db.cursor(); cur.execute(...)`).
  - **4 / 25 flips are `CWE-798` (`1`) and `CWE-347` (`3`, firing `CWE-798`):** [`src/engine/invariants.rs`](../src/engine/invariants.rs#L226-L237) (`is_secret_identifier`) triggers only if a variable name contains substrings like `SECRET`, `PASSWORD`, or `API_KEY`. Renaming `SECRET_KEY = "server_jwt_secret_token"` to `var_0` disables detection (and reveals that `CWE-347` fixtures were only being flagged via module-level `SECRET_KEY` rather than JWT verification rules).

### 2.3 False Positive Rate (`FPR = 0.141`, `18 / 128`)
Inspecting all **18 clean False Positives** reveals five distinct, structural root causes rather than random noise:

1. **Over-broad `call: write` in `CWE-079` (`5` FPs: `2` sole-cause + `3` co-occurring):**  
   [`rules/python/cwe-079.yaml`](../rules/python/cwe-079.yaml#L54-L59) declares bare `call: write`, which matches `f.write(...)` and `os.write(...)` on local file handles/descriptors in `CWE-367`, `CWE-276`, and `CWE-434` samples.
2. **`os.open(...)` bypasses `CWE-022` / `CWE-434` open-mode guards (`2` co-occurring FPs in `CWE-367` and `CWE-276`):**  
   In [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L79-L83), `call_name_matches("open", "os.open")` returns `true`, but lines [`L370`](../src/engine/propagate/sinks.rs#L370) and [`L372`](../src/engine/propagate/sinks.rs#L372) check `name != "open"`, skipping both `!is_write_mode_open(args)` (`CWE-022`) and `is_cwe_434_upload_open(...)` (`CWE-434`) whenever the call is `os.open(...)`.
3. **Unconditional `parameter: any` seeding + `_`-only helper suppression (`6` FPs across `CWE-022`, `CWE-089`, `CWE-918`):**  
   - Every Python rule file declares `parameter: any` (`source_is_any_parameter` in [`src/engine/propagate/mod.rs`](../src/engine/propagate/mod.rs#L163-L180)), tainting even `base_dir`/`base`/`conn`/`upload_dir` parameters. In `CWE-022`, `os.path.join(base_dir, os.path.basename(filename))` stays tainted via `base_dir` even after `os.path.basename(filename)` neutralizes `filename`.
   - [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L479) suppresses standalone helper findings only when `ctx.func_name.starts_with('_')`. Non-underscore internal helpers called after sanitization/parameterization (`load_from_disk`, `load_document`, `query_database`, `request_remote`) still emit standalone FPs.
4. **Missing sanitization / constant-folding / guard-validation semantics (`4` FPs):**
   - `if False:` dead branch in `CWE-089` fires because [`src/engine/propagate/stmt.rs`](../src/engine/propagate/stmt.rs#L359-L413) (`walk_if`) does not evaluate constant boolean conditions (`False`/`True`).
   - `ALLOWED_SORT_COLUMNS.get(sort_key, "created_at")` in `CWE-089` propagates `sort_key`'s taint through [`conservative_call_default`](../src/engine/propagate/expr.rs#L351-L382) even though `ALLOWED_SORT_COLUMNS` is a module-level constant dict literal.
   - Derived `urlparse(url)` allowlist guards (`if parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS:`) in `CWE-918` clear `parsed` / `parsed.hostname` rather than the underlying `url` passed to `urlopen(url)`.
   - `if ext not in ALLOWED_EXTENSIONS: raise ...; safe_name = str(uuid.uuid4()) + ext` in `CWE-434` retains taint on `ext` / `safe_name`.
5. **Module-level `SECRET_KEY` in non-secret JWT verification fixtures (`2` FPs in `CWE-347`):**  
   [`src/engine/invariants.rs`](../src/engine/invariants.rs#L226-L250) flags `SECRET_KEY = "server_jwt_secret_token"` inside safe `jwt.decode` test fixtures.

### 2.4 Line Localization (`Line IoU = 0.597`)
- [`test-framework/eval/metrics/stats.py`](../../test-framework/eval/metrics/stats.py#L102-L122) (`compute_line_localization`) averages `line_iou`, `line_hit_rate`, and `line_exact_match` across **all `176` positive samples** (FNs contribute `0.0`):
  - **84% of the IoU gap (`59 / 176` samples)** is simply **False Negatives** (`Recall = 0.665`).
  - **Among the `117` True Positives alone, mean Line IoU is `0.8974`** (`104 / 117` exact matches; only `13` imperfect TPs: `11` with `IoU = 0.0`, `2` with `IoU = 0.5`).
  - Of those `13` imperfect TPs: `4` are interprocedural helper-return findings where FlowScope flagged the caller's sink line (`sarif/serialize.rs:190` emits `code_flow.last().line`) while `synth_python` annotated the string-builder helper line (even though `codeFlows` already contains that step!); `5` are wrong-CWE accidental hits (`CWE-079` `f.write` or `CWE-798` `SECRET_KEY` firing on `CWE-367`, `CWE-276`, `CWE-347` fixtures); `1` is async XSS line `7` vs `6`; `2` are multi-sink double hits (`[3, 4]` and `[9, 10]`).
- **Evaluation harness artifact on `strip_comments` / `dead_code`:** Clean classification is unchanged (`ΔMCC = 0.000`), but `Line IoU` drops to `0.438` (`strip_comments`) and `0.011` (`dead_code`) because `PerturbationSuite` shifts line numbers without remapping `vulnerable_lines`.

### 2.5 Binary `y_prob` Calibration & Flat Threshold Sweep
- `flowscope (none)` produces an **identical operating point** (`MCC = 0.521`, `F1 = 0.752`, `FPR = 0.141`, `Precision = 0.867`, `Recall = 0.665`) at every cutoff `0.1..0.9`, and scores `Recall@5 = 0.365` (lower than `baseline (none)`'s `0.387`, despite `flowscope` having higher `PR-AUC` `0.770` vs `0.736`).
- **Architectural cause:** [`Finding`](../src/engine/model.rs#L12-L21) has only `level: &'static str` (hardcoded `"error"`), [`SarifResult`](../src/sarif/model.rs#L112-L124) emits no `rank` or `properties.confidence`, and [`flowscope_runner.py`](../../test-framework/eval/runners/flowscope_runner.py#L161-L167) therefore maps any finding to `y_prob = 1.0` and non-findings to `0.0`. Without graded confidence, users cannot tune precision/FPR for `1–5%` base-rate codebases or prioritize high-confidence findings in triage queues.

### 2.6 Low, Zero, and Negative-MCC CWE Slices
Grouping all CWE slices with `MCC < 0.50` or `FPR >= 0.20` from `results_report_metrics.json`:

| CWE Slice | `n` (Pos/Neg) | MCC | F1 | FPR | Line IoU | Primary Failure Mode |
| --- | --- | --- | --- | --- | --- | --- |
| `CWE-347` | 6 (3/3) | **-0.333** | 0.333 | 0.667 | 0.000 | No JWT rule; module `SECRET_KEY` triggers `CWE-798` instead |
| `CWE-367` | 7 (3/4) | 0.000 | 0.600 | **1.000** | 0.000 | No TOCTOU rule; `CWE-079` `call: write` + `os.open` fire on all samples |
| `CWE-276` | 4 (2/2) | 0.000 | 0.667 | **1.000** | 0.000 | No `os.chmod(..., 0o777)` rule; `CWE-079` `write` + `os.open` fire on all samples |
| `CWE-611` | 7 (3/4) | 0.000 | 0.000 | 0.000 | 0.000 | `rules/python/xxe.yaml` omits `from lxml import etree` (`etree.fromstring`) |
| `CWE-776` | 4 (2/2) | 0.000 | 0.000 | 0.000 | 0.000 | Not in `IN_SCOPE_CWES`; no `XMLParser(huge_tree=True)` rule |
| `CWE-338` | 4 (2/2) | 0.000 | 0.000 | 0.000 | 0.000 | Not in `IN_SCOPE_CWES`; no weak PRNG (`random.*`) rule |
| `CWE-601` | 4 (2/2) | 0.000 | 0.000 | 0.000 | 0.000 | Dict `Location` header return & unanchored `re.match` bypass not modeled |
| `CWE-269`, `CWE-306`, `CWE-362`, `CWE-863` | 3–4 each | 0.000 | 0.000 | 0.000 | 0.000 | No Python rules / structural checks (priv-drop, missing auth, async TOCTOU, IDOR) |
| `CWE-287`, `CWE-352`, `CWE-862` | 3–7 each | 0.000 | 0.000 | 0.000 | 0.000 | Invariant rules require `f.route_info.is_some()` & specific decorator/sink names |
| `CWE-327` | 9 (4/5) | 0.395 | 0.400 | 0.000 | 0.250 | Missing `AES.MODE_ECB` & alias propagation (`factory = DES; factory.new(...)`) |
| `CWE-434` | 11 (6/5) | 0.467 | 0.727 | 0.200 | 0.583 | Missing `file_obj.save` (`CWE-434`) + `ALLOWED_EXTENSIONS`/`uuid4` FP |
| `CWE-089` | 37 (24/13) | 0.500 | 0.800 | 0.231 | 0.708 | `cursor.execute` / `conn.execute` receiver sensitivity + 3 avoidable FPs |

---

## 3. Prioritized Improvement Plan

Priority order balances **expected MCC & FPR lift on `synth_python`**, **robustness under perturbations**, **real-world `1–5%` base-rate precision**, and **implementation effort**.

---

### P0 — Eliminate High-Leverage Precision Bugs & Receiver-Name Fragility
**Target impact:** Eliminate `~9–11` of `18` clean FPs (halving FPR from `0.141` toward `~0.06`), cut `rename` `ΔMCC` loss from `-0.059` toward `~0.00`, and fix `CWE-276` / `CWE-367` / `CWE-089` / `CWE-022` distortions.

#### P0.1 Scope `CWE-079` `write` Sink to HTTP Response Contexts
- **Evidence:** Bare `call: write` in [`rules/python/cwe-079.yaml`](../rules/python/cwe-079.yaml#L54-L59) fires on `f.write(...)` and `os.write(...)` across `CWE-276`, `CWE-367`, and `CWE-434` (`5` FPs + `5` misattributed TP lines).
- **Files:** [`rules/python/cwe-079.yaml`](../rules/python/cwe-079.yaml), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs).
- **Changes:**
  1. Remove bare `call: write` from `rules/python/cwe-079.yaml` (or restrict `.write(...)` in `sinks.rs` using local receiver provenance/type hints: allow when receiver parameter/type is `StreamWriter`, `HttpResponse`, `Response`, `wfile`, `self.wfile`, or `resp`/`response`/`writer` in an HTTP/socket handler, and **exclude** receivers bound by `open(...)`, `os.fdopen(...)`, `io.open(...)`, `os.open(...)`, or `os.write`).
  2. Keep `return_value: true` (`is_string_building_shape`), `response.write`, and framework sinks (`render_template_string`, `mark_safe`, etc.).
- **Verification:** Re-run `CWE-276` (`b4938694049f26c4`), `CWE-367` (`d60fcc5cc402aadf`, `0d0e917dcdfa9bc6`), and `CWE-079` (`bfdaa25cc9a4f3fc`) integration tests; confirm `0` `CWE-079` findings on file `open()`/`fdopen()` writes.

#### P0.2 Fix `os.open` Bypass in `CWE-022` / `CWE-434` Sink Guards
- **Evidence:** `sinks.rs` lines [`L370`](../src/engine/propagate/sinks.rs#L370) and [`L372`](../src/engine/propagate/sinks.rs#L372) check `name != "open"`, so `os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)` bypasses both `!is_write_mode_open(args)` (`CWE-022`) and `is_cwe_434_upload_open` (`CWE-434`), causing FPs on `d60fcc5cc402aadf` and `84f88ae73578e7c4`.
- **Files:** [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L191-L240), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L367-L376).
- **Changes:**
  1. Introduce `is_open_family_call(name: &str) -> bool` matching `"open"`, `"builtins.open"`, `"io.open"`, `"os.open"`, `"aiofiles.open"`.
  2. Teach `is_write_mode_open(args, name)` to inspect integer/bitwise `os.open` flags (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_APPEND`, `O_TRUNC`, `O_EXCL`) in `args[1]` when `name == "os.open"`.
  3. Apply `!is_write_mode_open` (`CWE-022`) and `is_cwe_434_upload_open` (`CWE-434`) to the entire `open` family, not just bare `"open"`.

#### P0.3 Replace Hardcoded Receiver Variable Names in Sinks with Provenance/Receiver-Agnostic Matching
- **Evidence:** `21 / 25` `rename` flips (`ΔMCC = -0.059`) and `CWE-089` FNs like `cur = db.cursor(); cur.execute(...)` occur because `rules/python/cwe-089.yaml` (`cursor.execute`), `sqlalchemy.yaml` (`conn.execute`, `session.execute`, `engine.execute`), `templates.yaml` (`env.from_string`), `nosql.yaml`, and `ldap.yaml` match literal receiver variable names.
- **Files:** [`src/ir/parser.rs`](../src/ir/parser.rs), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs), [`src/engine/propagate/stmt.rs`](../src/engine/propagate/stmt.rs), [`rules/python/*.yaml`](../rules/python/).
- **Changes:**
  1. **Lightweight local receiver type/origin tracking in `Ctx` (`expr.rs` / `stmt.rs`):** Track a `var_origins: HashMap<String, String>` mapping local variables and typed parameters to their origin class/constructor/module (e.g., `x = db.cursor()` / `x = sqlite3.connect(...).cursor()` -> origin `dbapi.Cursor`; `x: sqlite3.Connection` -> `dbapi.Connection`; `x = jinja2.Environment(...)` -> `jinja2.Environment`; `x = pymongo...` -> `pymongo.Collection`). Track across `Assign` and `With` (`with db.cursor() as var_3:`).
  2. **Receiver-type sink patterns (or method-name + origin/import gate):** Allow rules to declare `receiver_type` / `method: execute` (or map `*.execute` when receiver origin is a DB/SQLAlchemy/async cursor/connection OR the file imports a DB driver like `sqlite3`, `psycopg2`, `pymysql`, `sqlalchemy`, `aiosqlite`, `asyncpg`, OR parameter/variable type annotation matches). Fall back safely so unrelated `.execute(...)` on non-DB objects in non-DB files does not explode FPR.
  3. Extend the same import/type-aware resolution to `env.from_string` -> `jinja2.Environment.from_string` and `etree.fromstring` -> `lxml.etree.fromstring` (also resolving `CWE-611` below!).
- **Verification:** Re-run `synth_python` under `none` and `rename`; target `CWE-089` `rename` flips dropping from `21` to `0` (`ΔMCC >= -0.01`).

#### P0.4 Implement Dead-Branch Folding, Dict-Lookup Neutralization, and `not in` Allowlist Guard Handling
- **Evidence:** `4` clean FPs (`2124ea8e4befea23` `if False:`, `57e8c25e0130596a` `ALLOWED_SORT_COLUMNS.get(sort_key, ...)`, `500558e68b9aeec6` `if ext not in ALLOWED_EXTENSIONS: raise` + `uuid4()`, `cc9efb1da55ed254` `urlparse` allowlist).
- **Files:** [`src/engine/propagate/stmt.rs`](../src/engine/propagate/stmt.rs), [`src/engine/propagate/expr.rs`](../src/engine/propagate/expr.rs), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs).
- **Changes:**
  1. **Constant-condition pruning in `walk_if` (`stmt.rs`):** If `cond` is literal `False` (`0`, `None`) skip `then_branch`; if `True`, skip `else_branch`.
  2. **Constant container `.get()` / subscript neutralization (`expr.rs`):** Collect module-level and local constant `Dict` / `Set` / `Tuple` / `List` literals whose values are all untainted literals. If `CONST_DICT.get(key, default)` or `CONST_DICT[key]` is evaluated when `CONST_DICT` is a constant literal map and `default` is untainted, return `None` (untainted) regardless of `key`.
  3. **Allowlist `not in` guard propagation (`stmt.rs`):** Ensure `if x not in ALLOWED: raise` / `return` clears `x` (and any variable `x` was derived from *only* if `x` is a direct alias or validated extension/scheme check; for `CWE-434`, recognize `ext = os.path.splitext(...)[1]; if ext not in ALLOWED_EXTENSIONS: raise` as neutralizing `ext` for file-type safety, so `str(uuid.uuid4()) + ext` is safe).
  4. **Derived-field validation propagation for `urlparse` (`CWE-918`):** Track `derived_from: HashMap<String, String>` for `parsed = urlparse(url)` / `host = parsed.hostname` so a raising guard on `parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS` clears taint on `url` for `CWE-918` along the validated continuation path (while explicitly **not** clearing unanchored `url.startswith(...)` or denylist `if "169.254.169.254" in parsed.netloc:` checks!).

---

### P1 — Entrypoint-Aware Sourcing, CWE-079 Summary Bug, and Risk Calibration
**Target impact:** Eliminate remaining standalone-helper FPs (`load_from_disk`, `load_document`, `query_database`, `request_remote`, `execute_http_request`), recover `CWE-079` interprocedural recall, and make threshold sweeps & `Recall@K` meaningful.

#### P1.1 Fix `CWE-079` Interprocedural Sink-Summary Composition Bug
- **Evidence:** [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L270) skips callee `param_sink_paths` composition whenever `sink_is_return_value(ctx.world.rules, ctx.cwe_id)` is `true`, breaking all interprocedural call-sink propagation for `CWE-079` (e.g., `bfdaa25cc9a4f3fc`).
- **Files:** [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L270), [`src/engine/propagate/stmt.rs`](../src/engine/propagate/stmt.rs#L118-L158).
- **Changes:**
  1. Remove the `!sink_is_return_value(...)` guard at `sinks.rs:270`.
  2. When `sink_is_return_value` is `true`, avoid double-counting a callee that *only* triggers `return_value: true` inside `check_sinks_in_expr` if the caller already evaluates the return value in `Stmt::Return` (`stmt.rs:119-158`) — distinguish `SinkHit` provenance (`CallSink` vs `ReturnValueSink`) on `FunctionSummary` rather than suppressing all `CallSink` composition.

#### P1.2 Replace `starts_with('_')` Helper Heuristic with Call-Graph Entrypoint Inference & Sink-Arg Context
- **Evidence:** `4` FPs (`2a8cdbaa...`, `ed06fda4...`, `3d1a6e71...`, `20ef32ea...`) occurred because non-underscore internal helpers (`load_from_disk`, `load_document`, `query_database`, `request_remote`) are called exclusively by same-file entrypoints after sanitization/parameterization, yet [`sinks.rs:479`](../src/engine/propagate/sinks.rs#L479) only suppresses `_`-prefixed functions. Meanwhile, `execute_http_request(url: str)` (`5682926d...`) and `save_upload(upload_dir, filename, content)` (`500558e6...`) suffer from `parameter: any` tainting benign parameters like `base_dir` / `upload_dir`.
- **Files:** [`src/engine/propagate/mod.rs`](../src/engine/propagate/mod.rs#L163-L180), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs#L473-L493), [`src/engine/summary.rs`](../src/engine/summary.rs).
- **Changes:**
  1. Compute **same-file / same-repo in-degree** from the call graph (`summary.rs`): if a function has **at least one internal caller in the scanned workspace** and **no route/CLI/exported-entrypoint indicator** (no `@app.route` / `@router.*` / `def main` / `__all__`), treat it as an internal helper whose parameter taint is supplied by its callers (just like `_`-prefixed helpers), rather than seeding every parameter as an unverified external source! *(Gate behind a flag or preserve `parameter: any` fallback for single-function snippet benchmarks where there are 0 callers in the file, so single-function recall does not drop!)*
  2. For `os.path.join(base_dir, name)` in `CWE-022`: when `os.path.basename(name)` (or `secure_filename(name)`) was explicitly applied to the final component, require evidence that `base_dir` is tainted from an **external source** (e.g. `request.*`, `params[...]`, `input`) rather than merely being a `base`/`base_dir`/`root`/`upload_dir` parameter.

#### P1.3 Calibrated Finding Confidence (`y_prob`) & SARIF `rank` Emission
- **Evidence:** Flat threshold sweep `[0.1..0.9]` (`MCC = 0.521` at all thresholds) and `Recall@5 = 0.365` (< `baseline`'s `0.387`) because `Finding` has only `level: "error"` and `flowscope_runner.py` emits binary `0.0 / 1.0`.
- **Files:** [`src/engine/model.rs`](../src/engine/model.rs), [`src/sarif/model.rs`](../src/sarif/model.rs), [`src/sarif/serialize.rs`](../src/sarif/serialize.rs), [`test-framework/eval/runners/flowscope_runner.py`](../../test-framework/eval/runners/flowscope_runner.py).
- **Changes:**
  1. Add `confidence: f32` (range `0.0..=1.0`, or SARIF standard `rank: f64` in `0.0..=100.0` + `properties.confidence`) to `Finding` and `SarifResult`.
  2. Compute a principled, rule- and provenance-driven confidence score (no dataset-specific overfitting):
     - **Explicit external source** (`request.*`, `fastapi.Query/Body`, `parse_args`, HTTP route handler with `route_info.is_some()`): higher base confidence (`0.85–0.95`).
     - **Conservative `parameter: any` assumption** with no explicit HTTP/CLI source in the call chain: lower base confidence (`0.55–0.70`), and lower still if the sink function is a generic utility wrapper (`execute_http_request(url)`) with 0 callers (`0.40–0.50`).
     - **Interprocedural / multi-hop confirmed source-to-sink path** vs. heuristic/invariant match: adjust confidence and `level` (`"error"` vs `"warning"`).
  3. Update `flowscope_runner.py` to read `max(result.get("rank", 100.0) / 100.0)` (or `properties.confidence`) as `y_prob`, and tune the decision threshold on held-out imbalanced (`1–5%` positive) validation splits to maximize MCC / control FPR.

---

### P2 — Close High-Yield Python Rule, Import-Alias, and IR Gaps
**Target impact:** Recover substantial recall across `CWE-611`, `CWE-776`, `CWE-327`, `CWE-347`, `CWE-434`, `CWE-078`, `CWE-022`, `CWE-601`, `CWE-338`, and `synth/async-python`.

#### P2.1 Import-Aware Sink & Sanitizer Resolution (`CWE-611` XXE + `CWE-776` + `CWE-327`)
- **Evidence:** `CWE-611` (`MCC = 0.000, n = 7`) and `CWE-776` (`MCC = 0.000, n = 4`) fail completely because `from lxml import etree; etree.fromstring(...)` does not literally match `lxml.etree.fromstring` in [`rules/python/xxe.yaml`](../rules/python/xxe.yaml). Similarly, `CWE-327` (`MCC = 0.395`) misses `factory = DES; factory.new(...)` and `AES.new(key, AES.MODE_ECB)`.
- **Files:** [`src/engine/naming.rs`](../src/engine/naming.rs), [`src/engine/propagate/sinks.rs`](../src/engine/propagate/sinks.rs), [`src/engine/invariants.rs`](../src/engine/invariants.rs), [`src/rules/loader.rs`](../src/rules/loader.rs), [`rules/python/xxe.yaml`](../rules/python/xxe.yaml), [`rules/invariants/cwe-327.yaml`](../rules/invariants/cwe-327.yaml).
- **Changes:**
  1. Consult `SourceFile.imports` (already parsed by `ir::parser`!) in `sinks.rs` / `invariants.rs` to normalize aliased module/symbol calls to their canonical qualified name (`from lxml import etree` -> `etree.fromstring` resolves to `lxml.etree.fromstring`, while `import xml.etree.ElementTree as etree` resolves to `xml.etree.ElementTree.fromstring` — preserving 0 FP on stdlib `ElementTree`!).
  2. Add `CWE-776` (and `CWE-338`, `CWE-347`, `CWE-367` — see P2.3) to `IN_SCOPE_CWES` in [`src/rules/loader.rs`](../src/rules/loader.rs#L13-L19).
  3. Add `XMLParser(..., huge_tree=True)` / `resolve_entities=True` invariant/sink rule for `CWE-776` & `CWE-611` (and exempt `XMLParser(resolve_entities=False, no_network=True)` as safe).
  4. In [`rules/invariants/cwe-327.yaml`](../rules/invariants/cwe-327.yaml) + `invariants.rs`: detect `Crypto.Cipher.AES.new(..., AES.MODE_ECB)` via `keyword_args` / positional mode `MODE_ECB`, and propagate simple alias assignments (`cipher_factory = DES`).

#### P2.2 Missing Python Sinks & Generator (`yield`) IR Support
- **Evidence:** `CWE-434` FNs (`file_obj.save(...)` in Flask), `CWE-078` FNs (`asyncio.create_subprocess_shell`), `CWE-022` FNs (`Path(base_dir) / asset_name` + `.read_text()`), and `synth/async-python` generator FNs (`async for uid in stream_ids(id_list)` where `yield item` is `Stmt::Other`).
- **Files:** [`src/ir/parser.rs`](../src/ir/parser.rs), [`rules/python/cwe-078.yaml`](../rules/python/cwe-078.yaml), [`rules/python/cwe-022.yaml`](../rules/python/cwe-022.yaml), [`rules/python/cwe-434.yaml`](../rules/python/cwe-434.yaml), [`rules/python/flask.yaml`](../rules/python/flask.yaml).
- **Changes:**
  1. Parse Python `yield` / `yield from` expressions in `src/ir/parser.rs` as return-contributing nodes (or `Stmt::Yield` handled identically to `Stmt::Return` for `return_hits` without terminating block execution), so generator summaries populate `param_return_path`.
  2. Verify `async for` in `tree-sitter-python` (if `for_statement` has an `async` child, `parse_block` already emits `Stmt::ForEach`, which will work once `stream_ids` returns taint!).
  3. Add `asyncio.create_subprocess_shell` (and `asyncio.subprocess.create_subprocess_shell`) to `cwe-078.yaml`.
  4. Add `pathlib.Path.read_text` / `read_bytes` / `write_text` / `write_bytes` (with receiver origin `Path(...)` via P0.3) to `cwe-022.yaml`.
  5. Add `FileStorage.save` / `<upload>.save` (when receiver originates from `request.files[...]` or annotated upload object) to `cwe-434.yaml` / `flask.yaml`.

#### P2.3 New Rules for High-Value Zero-MCC CWEs (`CWE-347`, `CWE-338`, `CWE-276`, `CWE-367`, `CWE-601`, `CWE-362`)
- **Evidence:** `CWE-347` (`MCC = -0.333`), `CWE-338` (`0.000`), `CWE-276` (`0.000`), `CWE-367` (`0.000`), `CWE-601` (`0.000`), `CWE-362` (`0.000`).
- **Files:** [`src/rules/loader.rs`](../src/rules/loader.rs), [`src/engine/invariants.rs`](../src/engine/invariants.rs), [`rules/invariants/`](../rules/invariants/), [`rules/python/`](../rules/python/).
- **Changes (strictly semantic, avoiding name-only heuristics):**
  1. **`CWE-347` (JWT verification):** Detect `jwt.decode(...)` with `options={"verify_signature": False}` (including dict variables passed interprocedurally via `decode_options = {"verify_signature": False}; _parse_payload(token, decode_options)`), `verify=False`, or `algorithms` containing `"none"`.
  2. **`CWE-798` scope refinement (`invariants.rs`):** Avoid firing `CWE-798` on benign test/placeholder keys when the string is solely passed to `jwt.decode(..., algorithms=["HS256"], options={"verify_signature": True, ...})` or add secret-entropy / assignment-context filtering so `CWE-347` negative samples are not mislabeled as `CWE-798` FPs. (In parallel, audit [`is_secret_identifier`](../src/engine/invariants.rs#L226) for `rename` robustness: detect secrets passed directly to credential sinks like `driver.connect(password=...)`, `jwt.decode(..., key=...)`, `hmac.new(...)` regardless of variable name!)
  3. **`CWE-338` (Weak PRNG):** Flag `random.Random(...)`, `random.choice(...)`, `random.randint(...)`, `random.randrange(...)` when used in token/secret/key-generation contexts or returned from functions without `secrets` module usage.
  4. **`CWE-276` (Incorrect Default Permissions):** Flag `os.chmod(..., mode)` / `os.open(..., mode)` when permission bits grant world-write/world-read (`0o777`, `0o666`, `stat.S_IWOTH`, `stat.S_IRWXO`).
  5. **`CWE-367` (TOCTOU) & `CWE-362` (Async Race):** Detect check-then-use patterns (`if os.path.exists(p)` / `os.access(p, ...)` / `os.path.islink(p)` followed by `open(p, ...)` in the same or callee function, unless `os.O_CREAT | os.O_EXCL` is used) and read-`await`-write patterns on `self.<attr>` (`CWE-362`).
  6. **`CWE-601` (Open Redirect):** Detect `{"status": 302, "headers": {"Location": url}}` dict returns (in addition to `redirect()`/`flask.redirect()`) and flag unanchored `re.match(r"https://...", url)` / `url.startswith("https://...")` guards as **non-sanitizing** (while recognizing anchored `^https://...$` or exact `parsed.netloc in ALLOWED_HOSTS` as safe).

---

### P3 — Localization Alignment, Invariant Generalization & Harness Improvements
**Target impact:** Improve `Line IoU` on TPs (`0.897 -> >0.95`), cover `CWE-287`/`CWE-352`/`CWE-862`/`CWE-863`/`CWE-269`/`CWE-306`, and eliminate evaluation blindspots.

#### P3.1 Multi-Step `codeFlows` / Localization Alignment
- **Evidence:** `4 / 13` imperfect TPs (`66d724ca...`, `e4d189ae...`, `638f53c2...`, `378b8377...`) failed `Line IoU` (`0.0`) solely because `locations[0]` emits only the sink line (`sarif/serialize.rs:190`) while `codeFlows` contains the helper return/construction line annotated as `vulnerable_lines`.
- **Files:** [`src/sarif/serialize.rs`](../src/sarif/serialize.rs), [`test-framework/eval/runners/flowscope_runner.py`](../../test-framework/eval/runners/flowscope_runner.py).
- **Changes:**
  1. Keep `locations[0]` on the primary physical sink (standard SARIF v2.1.0 convention), and optionally verify whether `relatedLocations` / `codeFlows` should be surfaced for localization diagnostics.
  2. In `flowscope_runner.py`, report *both* sink-only `line_iou` (primary) and `code_flow`-aware `trace_hit_rate` so interprocedural findings are not misread as localization errors when the sink is in the caller and the bug annotation is in the helper.
  3. Once `P0.1` (`call: write`) and `P2.3` (`CWE-347`, `CWE-276`, `CWE-367`) land, the `5` wrong-CWE `IoU = 0.0` TPs will shift to exact sink lines automatically.

#### P3.2 Unanchored Regex & Denylist Sanitizer Awareness (`CWE-078`, `CWE-601`, `CWE-918`)
- **Evidence:** `5040418b646dede1` (`CWE-078`: `re.match(r"^https://example\.com", url_or_host)` without `$`), `5b0cfebf4b2c9d78` / `9c63234b46fb0f5e` (`CWE-601`), and `b4df5e5a35f36972` / `f511a22d8525ed41` (`CWE-918`: `url.startswith(...)` / denylist `"169.254.169.254" in parsed.netloc`) show that `walk_if` in [`stmt.rs`](../src/engine/propagate/stmt.rs#L384-L399) clears taint indiscriminately on *every* `if <var_check>: raise/return` guard, even weak denylists or unanchored regexes!
- **Files:** [`src/engine/propagate/stmt.rs`](../src/engine/propagate/stmt.rs#L359-L413).
- **Changes:**
  - Tighten `walk_if` guard-clause taint clearing so **denylist checks** (`if ".." in x: raise`, `if "169.254.169.254" in host: raise`) and **unanchored regex/prefix checks** (`re.match` without `$`/`\Z` anchor, `startswith` on URLs without host-boundary check) do **not** clear taint on injection/SSRF/redirect variables. *(Validate carefully against existing unit/integration tests so real allowlist guards like `full.startswith(base + os.sep)` remain cleared.)*

#### P3.3 Access-Control & Auth Invariant Generalization (`CWE-287`, `CWE-352`, `CWE-862`, `CWE-863`, `CWE-269`, `CWE-306`)
- **Evidence:** `CWE-287`, `CWE-352`, `CWE-862`, `CWE-863`, `CWE-269`, `CWE-306` all score `MCC = 0.000` (`n = 3..7` each) because [`invariants.rs`](../src/engine/invariants.rs#L52-L66) only fires on functions with `f.route_info.is_some()` and specific hardcoded call/decorator names (`Model.delete`, `db_delete_user`).
- **Note:** Because these CWEs are deeply semantic (e.g. `delete_account(requesting_user, target_account_id)` without checking `requesting_user`), broad keyword heuristics risk catastrophic FPR at `1–5%` base rates. Keep these **gated behind explicit structural evidence** (e.g., `authenticate(...)` returning a boolean parameter `client_claims_authenticated` directly -> `CWE-287`; explicit `_drop_privileges()` returning `False` or unchecked return value -> `CWE-269`) and defer fuzzy function-name heuristics unless validated on negative-heavy corpora.

#### P3.4 Evaluation Harness Fixes (`test-framework/eval`)
- **Files:** [`test-framework/eval/perturbations/`](../../test-framework/eval/perturbations/), [`test-framework/eval/run_eval.py`](../../test-framework/eval/run_eval.py).
- **Changes:**
  1. **Line-offset remapping in `PerturbationSuite`:** Map `vulnerable_lines` across `strip_comments` and `dead_code` insertions so `Line IoU` under line-shifting perturbations (`0.438`, `0.011`) reflects true localization rather than stale ground-truth line numbers.
  2. **Multi-seed & base-rate realistic evaluation:** Re-run with `--seeds 42,43,44`, include `invert_control_flow` and `wrap_adversarial`, add `>100` LOC functions (currently `n = 0` in `synth_python`), and benchmark on `1–5%` positive-prevalence splits (e.g., `PrimeVul` / `CVEfixes` / negative-heavy `synth`).

---

## 4. Sequenced Roadmap & Acceptance Gates

| Phase | Items | Primary Target Metric | Acceptance Gate |
| --- | --- | --- | --- |
| **Phase 1 (Quick Wins)** | `P0.1` (`CWE-079` `write`), `P0.2` (`os.open`), `P0.4` (`if False`, const dict, allowlist guards), `P1.1` (`CWE-079` summary gate) | **FPR & Clean MCC** | `FPR <= 0.07` (down from `0.141`), Clean `MCC >= 0.60`, 0 regressions on `CWE-094`/`CWE-502`/`CWE-020` |
| **Phase 2 (Rename & Alias Hardening)** | `P0.3` (receiver-origin tracking for SQL/Jinja/NoSQL/LDAP), `P2.1` (import-aware `lxml.etree` + `CWE-776` + `CWE-327` `MODE_ECB`) | **Rename Robustness & XXE** | `rename` `ΔMCC >= -0.015` (from `-0.059`), `CWE-611` `MCC >= 0.70`, `CWE-089` `MCC >= 0.75` |
| **Phase 3 (Calibration & Entrypoint Precision)** | `P1.2` (in-degree entrypoint scoping), `P1.3` (continuous `y_prob`/SARIF `rank`), `P3.4` (line remapping + `1–5%` split) | **Calibration & Prod FPR** | Non-flat `[0.1..0.9]` threshold sweep, `PR-AUC >= 0.85`, `Recall@5 >= 0.50`, `FPR <= 0.03` on `1–5%` prevalence split |
| **Phase 4 (Recall & Structural CWE Expansion)** | `P2.2` (`yield` IR, `create_subprocess_shell`, `Path.read_text`, `.save`), `P2.3` (`CWE-347`, `CWE-338`, `CWE-276`, `CWE-367`, `CWE-601`, `CWE-362`), `P3.2` (weak-guard tightening) | **Breadth & Overall MCC** | Overall `MCC >= 0.72` on `synth_python`, `Line IoU >= 0.75`, positive MCC across `>= 80%` of evaluated CWEs |

---

## 5. Verification Command Checklist

After implementing each phase in `flowscope`:

```bash
# 1. FlowScope Rust unit & integration suite
cd /Volumes/mini-m4-2tb/src/ai-security/testing/flowscope
cargo test

# 2. Rebuild binary installed at ~/.local/bin/flowscope (or point runner to target/release/flowscope)
cargo build --release

# 3. Re-run evaluation harness across clean + perturbations + ablations + multi-seed
cd /Volumes/mini-m4-2tb/src/ai-security/testing/test-framework
python -m eval.run_eval --dataset eval/datasets/splits/synth_python.jsonl --models flowscope baseline --seeds 42,43,44
```

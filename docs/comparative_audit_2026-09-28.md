# Comparative SAST Audit: Flowscope vs. Semgrep vs. Bandit

**Date**: 2026-09-28  
**Target**: a private Python service, scanned locally and not vendored in this repository  
**Scale**: 34,665 LOC across 254 Python source files  
**Engines Evaluated**:
- **Flowscope v0.4.0** (Interprocedural Rust taint engine, rules: `rules/python`)
- **Semgrep OSS v1.178.0** (Syntactic/semantic rule engine, ruleset: `p/security-audit`)
- **Bandit v1.9.4** (Python AST vulnerability scanner)

Raw scanner output from that tree is not published. It included source snippets and a full file layout of a private repository.

---

## 1. Executive Summary & Findings Matrix

| Metric | Flowscope v0.4.0 | Semgrep OSS v1.178.0 (`p/security-audit`) | Bandit v1.9.4 |
|---|---|---|---|
| **Execution Time** | ~18s (single thread IR) | ~6s | ~2s |
| **Total Findings** | **0** (post-remediation) | **19** | **180** (1 High, 15 Med, 164 Low) |
| **High Severity Findings** | 0 | 1 (`subprocess-shell-true`) | 1 (`tarfile_unsafe_members`) |
| **Medium Severity Findings** | 0 | 18 (`dynamic-urllib-use-detected`) | 15 (13x `urllib`, 1x `bind_0.0.0.0`) |
| **Low Severity Findings** | 0 | 0 | 164 (`try-except-pass`, `try-except-continue`, partial path subprocess) |
| **Coverage Gaps / Warnings** | **47,510** work budget notifications | 0 | 0 |

---

## 2. Findings Detected by Bandit / Semgrep but Missed by Flowscope

### Finding 1: Archive Decompression Path Traversal / Zip Slip (CWE-22)
- **Tool**: Bandit (`B202:tarfile_unsafe_members`, Severity: High, Confidence: High)
- **Shape**: `tarfile.extractall(dest)` on a fallback path that does not pass `filter="data"`.
- **Why Bandit Found It**:
  Bandit specifically tracks calls to `tarfile.extractall()` and `tarfile.extract()` without safe member filtering, recognizing that archive entries can contain relative path traversal components or absolute paths that write outside `dest`.
- **Why Flowscope Missed It**:
  Flowscope's `cwe-022.yaml` at the time only defined `call: open` as its sink pattern. It had no sink definitions for `tarfile.extractall`, `tarfile.extract`, `zipfile.ZipFile.extractall`, or `zipfile.ZipFile.extract`.

---

### Finding 2: Subprocess Execution with `shell=True` (CWE-78)
- **Tool**: Semgrep (`python.lang.security.audit.subprocess-shell-true.subprocess-shell-true`, Severity: High)
- **Shape**: `subprocess.Popen(command, shell=True, ...)` where `command` is a parameter of an internal helper.
- **Why Semgrep Found It**:
  Semgrep has a structural rule searching for `subprocess.$FUNC(..., shell=True, ...)` where `$FUNC` is any subprocess execution entrypoint (`Popen`, `run`, `call`, `check_output`).
- **Why Flowscope Missed It**:
  Flowscope's `cwe-078.yaml` modeled command injection only as taint reaching `subprocess.Popen`. The missed call passed `shell=True` and a parameter that was not traced from a public entrypoint, and the surrounding function was also subject to summary-budget exhaustion.

---

### Finding 3: Dynamic URL Schemes & Unvalidated Transports (CWE-918 / CWE-22)
- **Tools**:
  - Semgrep (`dynamic-urllib-use-detected`, 18 findings)
  - Bandit (`B310:urllib-urlopen`, 13 findings)
- **Shape**: `urllib.request.urlopen` on a URL taken from configuration or an object field, across 18 call sites. One site passed a function parameter and was the only one Flowscope flagged.
- **Why Semgrep & Bandit Found Them**:
  Both engines flag any dynamic invocation of `urllib.request.urlopen` because Python's `urllib` natively supports `file://`, `gopher://`, and `ftp://` schemes unless explicitly filtered.
- **Why Flowscope Missed Them**:
  Flowscope's `cwe-918.yaml` is taint-driven: it flags `urlopen` only when an untrusted function parameter flows into the URL without a sanitizing guard. URLs built from object attributes or configuration fields were treated as untainted.

---

## 3. The Work Budget Exhaustion Anomaly (47,510 Coverage Gaps)

During the scan of that `src/` tree (34,665 LOC across 254 files), Flowscope generated **47,510 warnings** that same-file summary computation exceeded its work budget, so cross-function facts for those functions might be incomplete.

### Forensic Root Cause
1. **Work Budget Constant Too Small**:
   In `src/engine/interprocedural.rs` / `propagate.rs`, the interprocedural worklist algorithm had a hard-coded iteration cap per function.
2. **Combinatorial Path Explosion in Modern Python**:
   Functions with pattern matching, multiple dictionary unpacks, context managers, or multiple branches exceeded the fixed iteration budget.
3. **Silent Degradation Risk**:
   When the work budget is exceeded, Flowscope drops cross-function propagation facts for that function. A tainted parameter or a nested sink can then be missed.

---

## 4. Key Takeaways & Recommendations

1. **Rule Coverage Blindspots**:
   Flowscope must expand beyond simple `open` and `subprocess` calls. Specific missing sinks at the time of the audit:
   - Archive extraction: `tarfile.extractall`, `zipfile.ZipFile.extractall` (Zip Slip / CWE-22).
   - Dynamic code execution: `importlib.import_module`, `__import__` (CWE-094).
   - Unsafe YAML loading: `yaml.load(..., Loader=yaml.Loader)` (CWE-502).

2. **Structural / Configuration Rules (Non-Taint)**:
   Some vulnerabilities are dangerous regardless of taint provenance, such as `subprocess.Popen(..., shell=True)` with a non-constant command, or `tarfile.extractall()` without a filter. Flowscope should support AST structural rules alongside taint rules.

3. **Worklist Budget Scaling**:
   The summary computation work budget should either:
   - Scale dynamically with function AST node count, or
   - Implement memoized sub-expression summarizing, or
   - Be configurable via CLI flag (`--work-budget <int>`).

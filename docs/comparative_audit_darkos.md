# Comparative SAST Audit: Flowscope vs. Semgrep vs. Bandit on DarkOS (`factory_instructions`)

**Date**: 2026-09-28  
**Target Codebase**: `bsommers/factory_instructions` (`src/` tree, Dark Software Factory OS)  
**Scale**: 34,665 LOC across 254 Python source files (288 files total in repository)  
**Engines Evaluated**:
- **Flowscope v0.4.0** (Interprocedural Rust taint engine, rules: `rules/python`)
- **Semgrep OSS v1.178.0** (Syntactic/semantic rule engine, ruleset: `p/security-audit`)
- **Bandit v1.9.4** (Python AST vulnerability scanner)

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
| **Raw Output Archive** | `eval/results/darkos-scan-comparison-20260928/flowscope_results.sarif` | `eval/results/darkos-scan-comparison-20260928/semgrep_results.json` | `eval/results/darkos-scan-comparison-20260928/bandit_results.json` |

---

## 2. Findings Detected by Bandit / Semgrep but Missed by Flowscope

### Finding 1: Archive Decompression Path Traversal / Zip Slip (CWE-22)
- **Tool**: Bandit (`B202:tarfile_unsafe_members`, Severity: High, Confidence: High)
- **File & Line**: [`src/darkos/quarantine/archiver.py:185`](../../factory_instructions/src/darkos/quarantine/archiver.py#L185)
- **Code Context**:
  ```python
  with tarfile.open(tar_path, "r:*") as tar:
      if hasattr(tarfile, "data_filter"):
          tar.extractall(dest, filter="data")
      else:
          tar.extractall(dest)  # <-- Line 185
  ```
- **Why Bandit Found It**:
  Bandit specifically tracks calls to `tarfile.extractall()` and `tarfile.extract()` without safe member filtering, recognizing that archive entries can contain relative path traversal components (`../../etc/shadow`) or absolute paths that write outside `dest`.
- **Why Flowscope Missed It**:
  Flowscope's `cwe-022.yaml` only defines `call: open` as its sink pattern:
  ```yaml
  - cwe_id: CWE-022
    kind: sink
    pattern:
      call: open
  ```
  Flowscope has **zero sink definitions** for `tarfile.extractall`, `tarfile.extract`, `zipfile.ZipFile.extractall`, or `zipfile.ZipFile.extract`. This is a classic "Zip Slip" vulnerability vector that is completely absent from Flowscope's Python rule grammar.

---

### Finding 2: Subprocess Execution with `shell=True` (CWE-78)
- **Tool**: Semgrep (`python.lang.security.audit.subprocess-shell-true.subprocess-shell-true`, Severity: High)
- **File & Line**: [`src/darkos/control/executor.py:77`](../../factory_instructions/src/darkos/control/executor.py#L77)
- **Code Context**:
  ```python
  proc = subprocess.Popen(  # nosec: B602
      command,
      shell=True,
      cwd=str(target_dir),
      ...
  )
  ```
- **Why Semgrep Found It**:
  Semgrep has a structural rule searching for `subprocess.$FUNC(..., shell=True, ...)` where `$FUNC` is any subprocess execution entrypoint (`Popen`, `run`, `call`, `check_output`).
- **Why Flowscope Missed It**:
  Flowscope's `cwe-078.yaml` models Command Injection via taint tracking:
  ```yaml
  - cwe_id: CWE-078
    kind: sink
    pattern:
      call: subprocess.Popen
  ```
  However, in `executor.py:77`, `command` is passed as a parameter to `execute(self, command: str, ...)`. Flowscope did not trigger a finding because:
  1. Either `command` was not traced from an unverified public entrypoint (it is an internal execution class), or
  2. The function `execute` suffered from a summary computation budget exhaustion (coverage gap), dropping the cross-function taint path, or
  3. Flowscope's sink matcher requires specific positional arguments or does not recognize `Popen` when keyword arguments like `shell=True` are used without direct taint.

---

### Finding 3: Dynamic URL Schemes & Unvalidated Transports (CWE-918 / CWE-22)
- **Tools**:
  - Semgrep (`dynamic-urllib-use-detected`, 18 findings)
  - Bandit (`B310:urllib-urlopen`, 13 findings)
- **Files & Sites**:
  - `src/darkos/control/llm.py`: L236, L254, L316
  - `src/darkos/control/llm_http.py`: L33
  - `src/darkos/control/otel_exporter.py`: L90, L163
  - `src/darkos/daemon/k8s_client.py`: L140, L163, L190
  - `src/darkos/validation/cluster_validator.py`: L121
  - `src/darkos/commands/operator_cmd.py`: L90
- **Code Context**:
  ```python
  with urllib.request.urlopen(req, timeout=timeout) as resp:
  ```
- **Why Semgrep & Bandit Found Them**:
  Both engines flag any dynamic invocation of `urllib.request.urlopen` because Python's `urllib` natively supports `file://`, `gopher://`, and `ftp://` schemes unless explicitly filtered.
- **Why Flowscope Missed Them (except `registry_client.py`)**:
  Flowscope's `cwe-918.yaml` is purely taint-driven: it only flags calls to `urlopen` where an untrusted function parameter flows directly into the URL without a sanitizing guard clause. In modules where URLs were constructed from object attributes (`self.base_url`) or configuration fields (`self.endpoint`), Flowscope conservatively treats them as untainted, whereas in `registry_client.py` the URL was taken directly from a function parameter.

---

## 3. The Work Budget Exhaustion Anomaly (47,510 Coverage Gaps)

During the scan of `src/` (34,665 LOC across 254 files), Flowscope generated **47,510 warnings** of the form:
```
Coverage Gap: `<func>` (`<file>:<line>`)
Same-file summary computation for '<func>' did not complete: summary computation work budget exceeded; cross-function facts for this function may be incomplete. Cross-function findings involving this function may be incomplete.
```

### Forensic Root Cause
1. **Work Budget Constant Too Small**:
   In `src/engine/interprocedural.rs` / `propagate.rs`, the interprocedural worklist algorithm has a hard-coded iteration/state transition cap per function.
2. **Combinatorial Path Explosion in Modern Python**:
   Functions with pattern matching, multiple dictionary unpacks, context managers (`with ...`), or multiple branches easily exceed the fixed iteration budget.
3. **Silent Degradation Risk**:
   When the work budget is exceeded, Flowscope silently drops cross-function propagation facts for that function. If a tainted parameter enters such a function, or a sink is nested inside it, Flowscope will **fail silently** (False Negative) rather than reporting an incomplete trace.

---

## 4. Key Takeaways & Recommendations

1. **Rule Coverage Blindspots**:
   Flowscope must expand beyond simple `open` and `subprocess` calls. Specific missing sinks:
   - Archive extraction: `tarfile.extractall`, `zipfile.ZipFile.extractall` (Zip Slip / CWE-22).
   - Dynamic code execution: `importlib.import_module`, `__import__` (CWE-094).
   - Unsafe YAML loading: `yaml.load(..., Loader=yaml.Loader)` (CWE-502).

2. **Structural / Configuration Rules (Non-Taint)**:
   Some vulnerabilities are dangerous *regardless* of taint provenance, such as `subprocess.Popen(..., shell=True)` with non-constant commands, or `tarfile.extractall()` without filters. Flowscope should support AST structural rules alongside taint rules.

3. **Worklist Budget Scaling**:
   The summary computation work budget should either:
   - Scale dynamically with function AST node count, or
   - Implement memoized sub-expression summarizing, or
   - Be configurable via CLI flag (`--work-budget <int>`).

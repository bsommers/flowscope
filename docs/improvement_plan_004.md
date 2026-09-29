# Flowscope Improvement Plan 004: Archive Sink Coverage, Structural Audits & Work Budget Scaling

**Date**: 2026-09-28  
**Status**: Ready for Implementation  
**Trigger**: Empirical Comparative SAST Audit on DarkOS (`bsommers/factory_instructions`, 34,665 LOC) vs. Bandit v1.9.4 and Semgrep v1.178.0 ([Report](comparative_audit_darkos.md))  
**Target Milestone**: Real-World Ecosystem Parity, Structural Sinks & Engine Scalability  

---

## 1. Executive Summary & Forensic Gaps

A comprehensive multi-engine security audit on the DarkOS codebase revealed four critical architectural gaps in Flowscope:

1. **Missing Archive Extraction Sinks (Zip Slip / CWE-22)**:
   - Bandit detected high-severity `tar.extractall()` without safe path filtering in `archiver.py`.
   - Flowscope missed this completely because `rules/python/cwe-022.yaml` only matches bare `call: open`.

2. **Subprocess `shell=True` Keyword Audit Gap (CWE-78)**:
   - Semgrep detected `subprocess.Popen(command, shell=True)` in `executor.py`.
   - Flowscope's `cwe-078.yaml` failed to alert because the rule only checks for positional parameter taint flow rather than auditing dangerous keyword flags (`shell=True`).

3. **Interprocedural Work Budget Exhaustion (47,510 Coverage Gaps)**:
   - On a moderate 34k LOC codebase, Flowscope emitted 47,510 `Same-file summary computation work budget exceeded` notifications.
   - Fixed-size worklist budgets silently dropped cross-function taint summaries in complex control-flow graphs, causing potential false negatives.

4. **Dynamic Transport & Scheme Audit Blindspot (CWE-918 / CWE-22)**:
   - Semgrep and Bandit flagged 18 dynamic `urllib.request.urlopen` invocation sites that accept unconstrained URL schemes (`file://`, `gopher://`).
   - Flowscope only flagged 1 of these sites (`registry_client.py`) where the argument was directly bound to an entrypoint parameter.

---

## 2. Implementation Initiatives

### Initiative 1: Archive Extraction Sink Expansion (`cwe-022.yaml`)
- **Target File**: `rules/python/cwe-022.yaml`
- **Specification**:
  Add sink patterns for Python standard library archive extractors:
  ```yaml
  - cwe_id: CWE-022
    kind: sink
    pattern:
      call: tarfile.TarFile.extractall
    description: >
      Extracting archive members without path validation allows arbitrary file overwrite
      via directory traversal (Zip Slip / CWE-22).

  - cwe_id: CWE-022
    kind: sink
    pattern:
      call: tarfile.TarFile.extract

  - cwe_id: CWE-022
    kind: sink
    pattern:
      call: zipfile.ZipFile.extractall

  - cwe_id: CWE-022
    kind: sink
    pattern:
      call: zipfile.ZipFile.extract
  ```
- **Sanitizers**:
  Add recognized sanitizer patterns:
  - `filter="data"` argument on Python 3.12+ `tarfile.extractall`.
  - Inline validation checks inspecting member path names with `os.path.abspath` or `is_relative_to`.

---

### Initiative 2: Structural Keyword Argument Matching (`shell=True` for CWE-078)
- **Target File**: `rules/python/cwe-078.yaml` & `src/ir/parser.rs`
- **Specification**:
  Enable rule definitions to match calls where specific keyword arguments are set to dangerous literals, regardless of whether the command string originated from an external entrypoint:
  ```yaml
  - cwe_id: CWE-078
    kind: sink
    pattern:
      call: subprocess.Popen
      keyword_args:
        shell: "True"
    description: >
      Subprocess execution with shell=True invites command injection if the command
      string contains any dynamic content.
  ```
- **Engine Support**:
  In `src/ir/python.rs`, record keyword arguments on AST Call nodes into the IR `Instruction::Call` metadata.

---

### Initiative 3: Dynamic Worklist Budget Scaling
- **Target File**: `src/engine/interprocedural.rs`
- **Specification**:
  1. Replace the hard-coded fixed state transition cap with a dynamic budget:
     $$\text{budget} = \max(\text{DEFAULT\_BUDGET}, \text{node\_count} \times 15)$$
  2. Add CLI flag `--work-budget <int>` to allow users to increase the threshold on complex enterprise codebases.
  3. Implement worklist state memoization: avoid re-evaluating equivalent IR state tuples during fixpoint convergence.

---

### Initiative 4: Integration Test Suite Expansion
- **Target Directory**: `tests/integration/`
- **New Test Cases**:
  1. `tests/integration/cwe_022_zipslip.rs`: Tests `tarfile.extractall(dest)` and `zipfile.ZipFile.extractall(dest)` detection.
  2. `tests/integration/cwe_078_shell_true.rs`: Tests `subprocess.Popen(cmd, shell=True)` detection.
  3. `tests/integration/work_budget_scaling.rs`: Verifies that complex nested control-flow graphs with $\ge 50$ AST nodes converge without exceeding the work budget.

---

## 3. Verification & Acceptance Criteria

1. **Benchmark Recall**:
   - `flowscope scan` on `factory_instructions/src/darkos/quarantine/archiver.py` must detect the `tar.extractall(dest)` vulnerability (`CWE-022`).
   - `flowscope scan` on `factory_instructions/src/darkos/control/executor.py` must detect the `Popen(..., shell=True)` vulnerability (`CWE-078`).
2. **Coverage Gap Reduction**:
   - Total `toolExecutionNotifications` on `factory_instructions` must drop by $> 80\%$ (from 47,510 down to $< 5,000$).
3. **Execution Latency**:
   - Full scan on 35k LOC must complete in $< 10$ seconds.

# Implementation Plan: Recall Expansion & Continuous Multi-Dimensional Benchmarking

**Feature**: Recall Expansion (58% -> 85%+), Multi-Language Agnostic Detection, and Continuous Scoring Gates  
**Spec**: [`docs/superpowers/specs/2026-09-11-recall-expansion-and-continuous-benchmarking-design.md`](docs/superpowers/specs/2026-09-11-recall-expansion-and-continuous-benchmarking-design.md)  
**Date**: 2026-09-11  
**Status**: Ready for Execution  

---

## 1. Plan Overview

This plan systematically addresses the 5 structural recall bottlenecks to elevate Flowscope's overall benchmark recall from **58%** to **>85%**, while maintaining **>=85% precision** and **< 25ms scan speed**, and embedding continuous scoring re-evaluation across all existing and future languages.

---

## 2. Work Breakdown & Tasks

### Task 1: Language-Agnostic Collection & Comprehension Lowering
- **Files**: `src/ir/parser.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`, `src/engine/propagate.rs`
- **TDD Steps**:
  1. Write failing tests in `tests/integration/test_comprehensions_and_transformers.rs` covering:
     - Python list/dict comprehensions (`[os.system(x) for x in payload]`, `{k: v for k, v in req.json()}`).
     - JS/TS `.map()`, `.filter()`, `.forEach()` callback dataflow.
     - Structured destructuring unpacking (`const { query } = req.body`, `a, b = tainted_tuple`).
  2. Implement synthetic SSA loop unrolling in Tree-Sitter IR parser for comprehension AST nodes.
  3. Propagate element-level taint while preserving collection-unit safety (fixed arg list protection).
  4. Verify all tests pass with sub-millisecond execution.

### Task 2: Field-Sensitive Class Instance Summaries (`self.*`, `this.*`)
- **Files**: `src/engine/model.rs`, `src/engine/summary.rs`, `src/engine/propagate.rs`
- **TDD Steps**:
  1. Write failing tests in `tests/integration/test_instance_field_mutation_summaries.rs` covering:
     - Constructor assignment (`self.raw_cmd = cmd`) and later method execution (`self.run()`).
     - Decoupled setter/getter method invocation sequences on class instances.
  2. Extend `FunctionSummary` to include `instance_state_in: BTreeSet<String>` and `instance_state_out: BTreeSet<String>`.
  3. In `analyze_function_composed`, chain receiver state mutations between consecutive method calls on the same object identifier.
  4. Verify zero recursion degradation and exact SARIF flow fidelity.

### Task 3: Ecosystem Rule Pack Expansion (NoSQL, LDAP, Template, XML)
- **Files**: `rules/python/`, `rules/javascript/`, `rules/go/`, `src/rules/loader.rs`
- **TDD Steps**:
  1. Write failing tests in `tests/integration/test_ecosystem_library_sinks.rs` covering:
     - NoSQL injection (MongoDB `find`, `db.command`, Redis `eval`).
     - Template injection (Jinja2 `from_string`, Mako, Pug/Jade).
     - LDAP injection (ldap3, search filters).
     - XML External Entity (XXE) and deserialization sinks.
  2. Create declarative YAML model packs (`rules/python/nosql.yaml`, `rules/python/templates.yaml`, `rules/javascript/nosql.yaml`, etc.).
  3. Wire dynamic loader and schema validation.
  4. Verify all new rules load with zero performance impact.

### Task 4: Class Hierarchy Analysis (CHA) & Interface Dispatch
- **Files**: `src/engine/naming.rs`, `src/engine/propagate.rs`
- **TDD Steps**:
  1. Write failing tests in `tests/integration/test_class_hierarchy_and_interfaces.rs` covering:
     - Go interface method calls dispatched to concrete struct receivers.
     - Python abstract base classes and polymorphic method overrides.
     - TypeScript interface dispatch.
  2. Build in-memory `ClassHierarchyIndex` during naming environment construction (Pass 1).
  3. In `propagate`, resolve interface call sites across candidate implementers and union summaries.
  4. Verify termination and cycle safety.

### Task 5: Automated Entrypoint & DTO Schema Inference
- **Files**: `src/engine/propagate.rs`, `src/ir/parser.rs`
- **TDD Steps**:
  1. Write failing tests in `tests/integration/test_dto_and_entrypoint_inference.rs` covering:
     - Typed DTO / Pydantic / Dataclass / Go struct parameters unmarshalling untrusted fields.
     - CLI argument parsers (`argparse`, `click`, `cobra`) auto-seeded as taint sources.
  2. Implement recursive type annotation inspection seeding DTO fields into initial taint sets.
  3. Verify private helper pruning is preserved to avoid false positive inflation.

### Task 6: Continuous Scoring Re-evaluation Engine & Benchmark Gate
- **Files**: `eval/`, `src/cli/args.rs`, `src/cli/mod.rs`, `src/report/compare.rs`, `docs/BENCHMARK_REPORT.md`
- **TDD Steps**:
  1. Write tests in `tests/contract/test_benchmark_scoring_gate.rs` verifying precision >= 85%, recall >= 85%, latency < 25ms.
  2. Implement `--verify-recall` flag in `flowscope compare` to assert threshold compliance.
  3. Update `docs/BENCHMARK_REPORT.md` and `docs/SCANNER_COMPARISON.md` with multi-dimensional score breakdowns.
  4. Run full test suite (`cargo test`) and clippy checks.
  5. Sync both remotes (`upstream` and `origin`).

---

## 3. Verification & Acceptance Criteria

- **Benchmark Score**: Ground-truth recall increases from 58% to **>= 85%**.
- **Precision Floor**: Overall precision remains **>= 85.0%**.
- **Performance Ceiling**: Full suite scan latency remains **< 25ms**; LSP keystroke latency **< 15ms**.
- **Code Quality**: 100% test pass rate with 0 clippy warnings.

---
name: continuous-scoring-reevaluation
description: Enforces continuous benchmark scoring re-evaluation across all 5 recall dimensions whenever new languages, frameworks, or capabilities are added to Flowscope.
---

# Continuous Scoring & Multi-Dimensional Recall Re-Evaluation

## Context & Purpose
As Flowscope expands language support (Python, JS/TS, Go, Java, C#, Rust, PHP) and framework coverage, empirical scoring must be continuously re-evaluated. This rule mandates that every newly introduced language, engine optimization, or framework model is benchmarked across all 5 core recall dimensions to prevent regression and drive steady recall improvements toward >85%.

---

## The Core Mandate

```
EVERY LANGUAGE & FEATURE ADDITION REQUIRES RE-EVALUATION ACROSS ALL 5 RECALL DIMENSIONS
```

Whenever a pull request or milestone introduces a new language frontend, framework pack, or taint engine refinement:

### 1. The 5 Core Recall Dimensions
The evaluation harness (`eval/` & `tools/evaluate_scanner.py`) must score the engine on:

1. **Ecosystem Sink Breadth**: Are all common standard library and third-party database, command, file, serialization, and network sinks modeled?
2. **Collection & Container Flow Depth**: Does taint survive list/set/dict comprehensions, `.map()`/`.filter()` transformations, unpacking, and iterator pipelines?
3. **Class & Instance Mutation State**: Are object field mutations (`self.field`, `this.prop`) correctly tracked across constructor and method call sequences?
4. **Dynamic Dispatch & Interface Resolution**: Does the engine resolve interface implementations, virtual method overrides, and function pointer dispatches?
5. **Entrypoint & DTO Schema Inference**: Are framework routes, CLI argument schemas, event consumers, and nested DTO/dataclass parameters automatically seeded as entrypoint sources?

---

### 2. Benchmark Scoring Gate Criteria
- **Precision Gate**: Must maintain **>= 85.0%** overall precision.
- **Recall Target**: Must improve or preserve recall without regressing existing language scores.
- **Flow Fidelity**: Must maintain **100% SARIF `codeFlows`** provenance coverage.
- **Latency Budget**: Must execute in **< 25ms** for full scans and **< 15ms** for LSP keystroke daemon updates.

---

### 3. Documentation Synchronization
Update `docs/BENCHMARK_REPORT.md` and `docs/SCANNER_COMPARISON.md` with the updated multi-language benchmark scorecards and dimension breakdown.

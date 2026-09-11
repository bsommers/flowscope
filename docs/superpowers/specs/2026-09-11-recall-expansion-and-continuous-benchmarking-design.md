# Design Specification: Recall Expansion & Continuous Multi-Dimensional Benchmarking

**Feature**: Recall Expansion (58% -> 85%+), Language-Agnostic Engine Generalization, and Continuous Benchmark Scoring  
**Date**: 2026-09-11  
**Status**: Approved Architectural Specification  
**Document**: `docs/superpowers/specs/2026-09-11-recall-expansion-and-continuous-benchmarking-design.md`  

---

## 1. Executive Summary & Problem Statement

Flowscope delivers industry-leading **~21ms execution speeds**, **87.9% precision**, and **100% SARIF `codeFlows` provenance coverage**. However, overall detection recall on ground-truth benchmark suites is currently **~58.0% (29/50 TP)**. 

Root-cause analysis across the false negative distribution reveals five structural bottlenecks:
1. **Unmodeled Ecosystem Sinks (~35% of FNs)**: Missing declarative models for NoSQL databases, LDAP, template engines, XML parsers, and cloud SDKs.
2. **Collection & Comprehension Boundaries (~25% of FNs)**: Taint dropping across list/dict comprehensions, `.map()`/`.filter()` transformations, and stream iterators.
3. **Class Instance Field Mutations (~20% of FNs)**: Lack of inter-method object property tracking (`self.field`, `this.prop`) across decoupled method calls.
4. **Dynamic Dispatch & Interface Polymorphism (~12% of FNs)**: Unresolved interface method calls (Go interfaces, TypeScript interfaces, Python ABCs).
5. **Non-Standard Entrypoint Sourcing (~8% of FNs)**: Unrecognized CLI argument parsers, background event consumers, and nested DTO/dataclass schemas.

This specification outlines the technical architecture to push recall to **>85%** while keeping the engine open to future language frontends (Java, C#, Rust, Ruby, PHP) and establishing **Continuous Scoring Re-evaluation** as a permanent core architectural principle.

---

## 2. Core Architectural Principles

1. **Principle I: Structural Tree-Sitter IR**: All optimizations operate on unified Tree-Sitter IR expressions (`ir::Expr`, `ir::Stmt`), ensuring that collection lowering and summary structures apply identically across all current and future languages.
2. **Principle II: Sub-Second Budget Guarantee**: All new analysis layers (CHA, instance state sets) must execute within a strict latency ceiling (< 25ms full scans; < 15ms LSP daemon updates).
3. **Principle III: Continuous Scoring & Dimension Gate**: Every new language, framework, or engine enhancement must be re-evaluated across all 5 recall dimensions using automated benchmark tooling.

---

## 3. Technical Architecture by Recall Dimension

```
                 UNIFIED RECALL EXPANSION ARCHITECTURE
                 
  ┌───────────────────────────────────────────────────────────────────┐
  │                    Tree-Sitter IR Frontend                        │
  │     (Python, JS/TS, Go, Java, C#, Rust, Ruby, PHP Frontends)      │
  └─────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
  ┌───────────────────────────────────────────────────────────────────┐
  │         Dimension 1: Generic SSA Collection & Loop Lowering       │
  │  - Comprehension unrolling: [f(x) for x in l] -> Loop(x, f(x))   │
  │  - Higher-order transformer lowering: .map(fn), .filter(fn)      │
  │  - Structured tuple/dict destructuring unpacking                  │
  └─────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
  ┌───────────────────────────────────────────────────────────────────┐
  │         Dimension 4: Class Hierarchy Analysis (CHA) Engine        │
  │  - Fast interface implementation map (Go interfaces, ABCs)        │
  │  - Polymorphic call target fan-out resolution                     │
  └─────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
  ┌───────────────────────────────────────────────────────────────────┐
  │       Dimension 2: Field-Sensitive Instance State Summaries       │
  │  - FunctionSummary tracking: (instance_in, instance_out) sets    │
  │  - Inter-method receiver mutation chaining (self.x = y)           │
  └─────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
  ┌───────────────────────────────────────────────────────────────────┐
  │      Dimension 3 & 5: Ecosystem Rule Models & Auto-Entrypoints    │
  │  - Dynamic dependency inference (requirements.txt, package.json) │
  │  - NoSQL, LDAP, XML, Template, and Cloud SDK sink packs          │
  │  - DTO/Pydantic/Dataclass recursive field seeding                │
  └─────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
  ┌───────────────────────────────────────────────────────────────────┐
  │         Dimension 6: Continuous Benchmark Scoring Engine          │
  │  - Automated multi-scanner regression harness (eval/ & compare)   │
  │  - Precision >= 85%, Recall >= 85%, Latency < 25ms verification   │
  └───────────────────────────────────────────────────────────────────┘
```

---

### 3.1 Dimension 1: Language-Agnostic Collection Lowering (`src/ir/`)
- **Comprehension Loop Unrolling**: In the IR parser, syntactic comprehensions are lowered into synthetic single-iteration SSA loops:
  - Python: `[f(x) for x in items]` -> creates a temporary iterator binding `x = element_of(items)` and calls `f(x)`.
  - JS/TS: `items.map((x) => f(x))` -> extracts callback target and propagates element taint.
- **Structured Destructuring**: Models tuple/array and dictionary destructuring assignment (`a, b = tainted_pair`, `const { user, token } = req.body`) maintaining precise sub-field taint mappings.

### 3.2 Dimension 2: Field-Sensitive Class Instance Summaries (`src/engine/summary.rs`)
- **Instance State in Function Summary**:
  ```rust
  pub struct FunctionSummary {
      pub return_tainted_by: BTreeSet<usize>,
      pub sink_reaches: Vec<SinkCallFact>,
      pub instance_state_in: BTreeSet<String>,   // Fields read from receiver
      pub instance_state_out: BTreeSet<String>,  // Fields mutated on receiver
  }
  ```
- **Inter-Method State Chaining**: When analyzing a class with methods `set_data(x)` and `execute()`, mutations to `self.field` are recorded in `instance_state_out` and propagated to subsequent method invocations on the same receiver object.

### 3.3 Dimension 3: Ecosystem Rule Pack Expansion (`rules/`)
- **Database & Data Store Models**:
  - MongoDB (`collection.find`, `collection.insert_one`, `db.command`).
  - Redis (`redis.eval`, `redis.execute_command`).
  - LDAP (`ldap3.Connection.search`, `ldap.search_s`).
- **Template & Presentation Engines**:
  - Jinja2 (`jinja2.Template`, `Environment.from_string`), Mako (`Template.render`), Pug/Jade (`pug.compile`).
- **XML/HTML Parsers & Serializers**:
  - `lxml.etree.fromstring`, `xml.dom.minidom.parseString`, `xml.sax.parse`.
- **Cloud SDK Sinks (AWS, GCP, Azure)**:
  - AWS SDK (`boto3.client('s3')`, `boto3.client('sqs')`, `boto3.client('lambda')`).

### 3.4 Dimension 4: Class Hierarchy Analysis (CHA) (`src/engine/naming.rs`)
- **Interface Implementation Index**: Builds an in-memory map of `Interface -> Vec<ConcreteType>` during Pass 1.
- **Polymorphic Call Resolution**: When an interface method or abstract function is invoked, the call graph fans out to all registered implementations, summarizing each candidate and merging taint flows.

### 3.5 Dimension 5: Automated Entrypoint & DTO Inference (`src/engine/`)
- **DTO / Dataclass Recursive Unpacking**: Automatically inspects typed parameter annotations (e.g. `def handler(payload: UserInputDTO)`). If `UserInputDTO` is a class/struct, all its scalar attributes are seeded as entrypoint taint sources.
- **Message Broker & Event Consumers**: Recognizes common worker callbacks (`@celery.task`, `def handle_message(msg)`, `sqs_handler(event)`).

### 3.6 Dimension 6: Continuous Scoring Re-evaluation Engine (`eval/`, `src/cli/`)
- **Automated Verification Subcommand**:
  ```bash
  flowscope compare --verify-recall --threshold 0.85
  ```
- **Automated Scorecard Generation**: Emits dimension-by-dimension radar charts and metrics in HTML/Markdown benchmark reports.

---

## 4. Scalability, Future Languages & Performance Budget

- **Language Extensibility**: Any new Tree-Sitter language grammar added to Flowscope automatically inherits collection unrolling, CHA resolution, instance state tracking, and DTO inference through the unified IR representation.
- **Performance Budget**:
  - Full project scans: **< 25ms** (maintained via memoized summary tables).
  - LSP daemon keystroke latency: **< 15ms** (in-memory buffer analysis with zero disk I/O).
  - Memory footprint: **< 30MB** resident memory.

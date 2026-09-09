# Roadmap: Domain Expansion & Framework Ecosystem

**Last Updated**: 2026-09-08  
**Current Status**: Phases 1–9 and Wave 1 & 2 Precision Engine Completed (`v0.3.1`)  
**Target Milestone**: Phase 10 through Phase 12  

---

## 1. Vision & Strategic Rationale

Flowscope has established sub-second interprocedural taint analysis across functions, files, modules, and microservice boundaries ([`specs/001-single-function-taint`](file:///home/bill/src/flowscope/specs/001-single-function-taint/spec.md) through [`specs/015-developer-tooling-and-git-integration`](file:///home/bill/src/flowscope/specs/015-developer-tooling-and-git-integration/spec.md)).

To expand Flowscope into enterprise-grade production environments while retaining its **21 ms** execution speed and deterministic SARIF v2.1.0 output, the roadmap is organized into domain tracks:
1. **Domain Focus (Non-Taint & Policy Invariant Detection)**: Detecting authorization/authentication omissions (`CWE-862`, `CWE-287`) and missing security controls (`CWE-352`, `CWE-798`) via Control-Dependence Graphs (CDG) and declarative invariant rules.
2. **Ecosystem Breadth (Production Framework Modeling)**: Deep modeling of real-world production stacks (FastAPI, Django, Flask, Celery, Redis/RQ, SQLAlchemy) to recognize framework-level sources, sinks, sanitizers, and routing entrypoints out of the box.
3. **Multi-Language Frontends**: Extending Flowscope's unified semantic IR to TypeScript/JavaScript and Go.

---

## 2. Multi-Phase Roadmap Overview

```
                        FLOWSCOPE EVOLUTION ROADMAP
                        
  ┌──────────────────────────────────────────────┐  ┌──────────────────────────────────────────────┐
  │     TRACK A: Policy & Missing-Check Engine   │  │    TRACK B: Framework Ecosystem Modeling     │
  │     (Expanding Beyond Pure Taint Tracking)   │  │    (Production Web, ORM, Queue Models)     │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Phase 6A: Guarded-Sink & Invariant Checks   │  │  Phase 6B: Core Web Framework Models         │
  │   - CDG post-dominance (CWE-862) [SHIPPED]   │  │   - FastAPI & Django ORM [SHIPPED]          │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Phase 7A: State & Flow-Invariant Tracking   │  │  Phase 7B: Async Task Queues & Workers       │
  │   - CSRF (CWE-352) & Secrets (CWE-798) [OK]  │  │   - Celery & Redis/RQ Channels [SHIPPED]     │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Phase 8: Declarative Schema & CLI [SHIPPED] │  │  Phase 9: Dev Tooling & Git / CI [SHIPPED]  │
  │   - .flowscope/models/*.yaml, CLI validate   │  │   - Pre-commit, GitHub Action, init, fix     │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Wave 1 & 2: Precision Engine [SHIPPED]      │  │  Phase 10: ORM & Flask Expansion [NEXT]     │
  │   - Scalar neutralization, assert guards, MRO│  │   - SQLAlchemy 2.0, Flask, Deserialization   │
  └──────────────────────────────────────────────┘  └──────────────────────────────────────────────┘
                                         │
                                         ▼
  ┌────────────────────────────────────────────────────────────────────────────────────────────────┐
  │                           Phase 11: Multi-Language Frontends (TS/JS & Go)                      │
  │               Phase 12: Precision Wave 3 (Field-Sensitive Dictionaries & Access Paths)         │
  └────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Phase Status & Breakdown

### Completed Milestones

- **Phase 6: Core Web Frameworks (FastAPI & Django) + Guard Invariants** ([`specs/011-framework-models-and-guard-invariants`](file:///home/bill/src/flowscope/specs/011-framework-models-and-guard-invariants/spec.md))
  - *Delivered*: FastAPI request models (`Query`, `Path`, `Body`, `Header`), Django view parameters, Django raw SQL sinks (`RawSQL`, `extra()`, `raw()`, `mark_safe`), and Missing Authorization guard checking (`CWE-862`).
- **Phase 7: Async Task Queues (Celery, RQ) + CSRF / Secret Invariants** ([`specs/012-state-and-csrf-invariants`](file:///home/bill/src/flowscope/specs/012-state-and-csrf-invariants/spec.md), [`specs/013-task-queues-and-async-workers`](file:///home/bill/src/flowscope/specs/013-task-queues-and-async-workers/spec.md))
  - *Delivered*: CSRF exemption detection (`CWE-352`), Hardcoded credentials detection (`CWE-798`), Celery (`.delay()`, `.apply_async()`) and RQ (`.enqueue()`) taint forwarding from web producers to worker consumers.
- **Phase 8: Declarative Framework Contract Schema v1** ([`specs/014-declarative-framework-schema`](file:///home/bill/src/flowscope/specs/014-declarative-framework-schema/spec.md))
  - *Delivered*: YAML schema definition, dynamic loading via `--models-dir` and `--model`, and CLI subcommands: `flowscope model validate` and `flowscope model list`.
- **Phase 9: Developer Tooling & Git / CI Integration** ([`specs/015-developer-tooling-and-git-integration`](file:///home/bill/src/flowscope/specs/015-developer-tooling-and-git-integration/spec.md))
  - *Delivered*: Native pre-commit hook ([`.pre-commit-hooks.yaml`](file:///home/bill/src/flowscope/.pre-commit-hooks.yaml)), GitHub Actions workflow ([`action.yml`](file:///home/bill/src/flowscope/action.yml)), project scaffolding (`flowscope init`), auto-remediation CLI (`flowscope fix`), and `--fail-on-findings` CI exit codes.
- **Wave 1 & Wave 2 Precision Engine (`v0.3.1`)** ([`docs/improvement_plan_001.md`](file:///home/bill/src/flowscope/docs/improvement_plan_001.md), [`docs/improvement_plan_002.md`](file:///home/bill/src/flowscope/docs/improvement_plan_002.md))
  - *Delivered*: Scalar type neutralization (`int`, `float`, `bool`, `uuid.UUID`), branch assertion guards (`assert x.isalnum()`), class inheritance MRO mixin walking (`PermissionRequiredMixin`), and SARIF sink result aggregation.

---

### Upcoming Roadmap Milestones

### Phase 10: Production Framework Model Packs Expansion
*Target: Next Milestone*
- **SQLAlchemy 2.0 ORM & Core Model Pack**:
  - Sinks: `session.execute(text(...))`, `conn.execute()`, raw `select().where()`.
  - Sanitizers: bound parameters, `bindparam()`, parameterized queries.
- **Flask Ecosystem Model Pack**:
  - Sources: `request.args`, `request.form`, `request.values`, `request.get_json()`, `request.cookies`.
  - Sinks: `render_template_string` (SSTI / `CWE-094`), `redirect(request.args.get('next'))` (Open Redirect / `CWE-601`).
- **Unsafe Deserialization & Cryptographic Invariants**:
  - Sinks: `yaml.load(Loader=Loader)`, `pickle.loads()`, `shelve.open()`.
  - Invariants: Weak hash usage (`hashlib.md5`, `hashlib.sha1`) without salt.

### Phase 11: Multi-Language Frontends
*Target: Upcoming Milestone*
- **JavaScript / TypeScript Frontend**:
  - Parser using `tree-sitter-typescript` and `tree-sitter-javascript`.
  - Framework models for Express.js, Next.js API routes, Fastify, NestJS.
- **Go Frontend**:
  - Parser using `tree-sitter-go`.
  - Framework models for `net/http`, Gin, Fiber, Echo, Chi.

### Phase 12: Precision Engine Wave 3
*Target: Precision & Soundness Evolution*
- **Field-Sensitive & Key-Sensitive Taint Tracking**:
  - Fine-grained access path tracking (`dict["key"]`, `obj.attr`) to prevent coarse-grained collection over-tainting.
- **Context-Sensitive Summary Specialization for Constant Flags**:
  - Specialize summaries for boolean/constant arguments (e.g. `format_data(val, sanitize=True)`).
- **Baseline Suppression Mode (`flowscope scan --baseline <sarif_file>`)**:
  - Suppress pre-existing alerts from legacy baselines to prevent CI blocking on untouched code.

---

## 4. Architectural Guardrails & Commitments

1. **Sub-Second Performance Guarantee**: All interprocedural analysis, CDG post-dominance checks, and framework models must execute within the function-summary evaluation budget without exponential state explosion.
2. **Zero Heuristic Guessing**: Invariants and guards must be evaluated strictly based on AST/CFG proofs; unannotated endpoints fall back cleanly without speculative alerts.
3. **Deterministic SARIF Emission**: All findings emit standard SARIF v2.1.0 records with rule IDs mapped to official MITRE CWEs and `result.taxa` referencing CAPEC and ATT&CK.

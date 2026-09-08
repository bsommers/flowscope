# Roadmap: Domain Expansion & Framework Ecosystem

**Date**: 2026-09-07  
**Status**: Approved Strategic Plan  
**Target Milestone**: Phase 6 through Phase 8

---

## 1. Vision & Strategic Rationale

Flowscope has established sub-second interprocedural taint analysis across functions, files, modules, and microservice boundaries (`specs/001` through `specs/010`).

To expand Flowscope into enterprise-grade production environments while retaining its **21 ms** execution speed and deterministic SARIF v2.1.0 output, this roadmap addresses two remaining frontiers:
1. **Domain Focus (Non-Taint & Policy Invariant Detection)**: Extending the engine to detect authorization/authentication omissions (`CWE-862`, `CWE-287`, `CWE-306`) and missing security controls (`CWE-352`, `CWE-798`) via Control-Dependence Graphs (CDG) and declarative invariant rules.
2. **Ecosystem Breadth (Production Python Framework Modeling)**: Deep modeling of real-world production stacks (FastAPI, Django, Flask, Celery, SQLAlchemy) to recognize framework-level sources, sinks, sanitizers, and routing entrypoints out of the box.

---

## 2. Multi-Phase Roadmap Overview

```
                       FLOWSCOPE EVOLUTION ROADMAP
                       
  ┌──────────────────────────────────────────────┐  ┌──────────────────────────────────────────────┐
  │     TRACK A: Policy & Missing-Check Engine   │  │    TRACK B: Framework Ecosystem Modeling     │
  │     (Expanding Beyond Pure Taint Tracking)   │  │    (Production Web, ORM, Queue Models)     │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Phase 6A: Guarded-Sink & Invariant Checks   │  │  Phase 6B: Core Web Framework Models         │
  │   - Control-Dependence Graph (CDG)           │  │   - FastAPI (Depends, Request, Body params)  │
  │   - Predicate absence (CWE-862, CWE-287)     │  │   - Django (Views, request.POST, ORM sinks)  │
  │   - Decorator / Middleware contract checks   │  │   - Flask (request.args, templates)          │
  ├──────────────────────────────────────────────┤  ├──────────────────────────────────────────────┤
  │  Phase 7A: State & Flow-Invariant Tracking   │  │  Phase 7B: Async Task Queues & Workers       │
  │   - Rate limiting & CSRF invariants (CWE-352)│  │   - Celery (@app.task, delay, apply_async)   │
  │   - Hardcoded secrets & permissions (CWE-798)│  │   - Redis / RQ background queues             │
  └──────────────────────────────────────────────┘  └──────────────────────────────────────────────┘
                                         │
                                         ▼
  ┌────────────────────────────────────────────────────────────────────────────────────────────────┐
  │                           Phase 8: Declarative Ecosystem Schema v1                             │
  │        (External, crowd-sourcable framework model packs without modifying engine Rust core)     │
  └────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Detailed Phase Breakdown

### Phase 6: Core Web Frameworks (FastAPI & Django) + Guard Invariants
- **Spec**: `specs/011-framework-models-and-guard-invariants`
- **Track A (Guard Invariants)**:
  - Extend `src/ir/cfg.rs` with Control-Dependence Graph (CDG) post-dominance relationships.
  - Introduce `Kind::Invariant` / `Kind::Guard` in `src/rules/model.rs`.
  - Detect sensitive actions executed without required auth decorators (`@login_required`, `@permission_required`, `@router.get(..., dependencies=[...])`).
- **Track B (Web Framework Models)**:
  - Model FastAPI request parameters (`Query`, `Path`, `Body`, `Form`, `Header`, `Request.json`).
  - Model Django view entrypoints (`request.GET`, `request.POST`, `request.FILES`, `request.COOKIES`) and dangerous ORM sinks (`RawSQL`, `extra(where=...)`, `raw()`, `mark_safe`).
  - Model Flask route parameters (`request.args`, `request.form`, `request.json`).

### Phase 7: Async Task Queues (Celery) + CSRF / Rate-Limit Invariants
- **Spec**: `specs/012-task-queues-and-state-invariants`
- **Track A (State Invariants)**:
  - Detect missing CSRF protection on mutating POST/PUT endpoints (`CWE-352`).
  - Detect hardcoded credentials and unsafe default permissions (`CWE-798`, `CWE-276`).
- **Track B (Task Queues)**:
  - Celery background worker call-site resolution (`task.delay(...)`, `task.apply_async(...)`).
  - Treat task arguments as cross-boundary taint channels from web producer to asynchronous worker consumer.

### Phase 8: Declarative Framework Contract Schema v1
- **Spec**: `specs/014-declarative-framework-schema`
- **Capability**:
  - Allow developers and security teams to author framework and library models in YAML (`.flowscope/models/*.yaml`, `--models-dir`, `--model`) without recompiling the Rust engine.
  - Built-in schema validation CLI: `flowscope model validate <path>...`.
  - Built-in model inspection CLI: `flowscope model list [--format table|json]`.


---

## 4. Architectural Guardrails & Constraints

1. **Sub-Second Performance Guarantee**: Any CDG or invariant check must execute within the function-summary evaluation budget without causing combinatorial state explosion.
2. **Zero Heuristic Guessing**: Invariants and guards must be declared explicitly; unannotated endpoints or unrecognized guards fall back cleanly without speculative alerts.
3. **Deterministic SARIF Emission**: All findings emit standard SARIF v2.1.0 records with rule IDs mapped to official MITRE CWEs and `result.taxa` referencing CAPEC and ATT&CK.

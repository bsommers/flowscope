# Implementation Plan: Web Framework Models & Invariant Guards (Spec 011)

**Branch**: `011-framework-models-and-guard-invariants` | **Date**: 2026-09-07 | **Spec**: [spec.md](./spec.md)

---

## Summary

Extends Flowscope's semantic engine with:
1. **Framework-Specific Taint Models**: Sinks, sources, and sanitizers for FastAPI, Django, and Flask.
2. **Decorator & Route Extraction**: Extracts `@app.get`, `@router.post`, Django views, and decorator arguments into `FunctionIr`.
3. **Invariant Guard Checker**: Evaluates Control-Flow post-dominance and decorator presence to detect Missing Authorization (`CWE-862`) and Missing Authentication (`CWE-287`).
4. **MITRE Taxonomy Enrichment**: Links `CWE-862` to CAPEC-180 and ATT&CK `T1078` in `rules/mappings/mitre.json`.

---

## Technical Context

- **Language**: Rust (stable).
- **Target Language**: Python 3.
- **Dependencies**: Uses `tree-sitter-python`, `serde`, `serde_yaml`.
- **Testing**:
  - Unit tests for decorator parsing and route extraction in `src/ir/parser.rs`.
  - Unit tests for invariant checking in `src/engine/invariants.rs`.
  - Integration tests for FastAPI/Django taint tracking and missing authorization detection.
  - Regression testing ensuring 100% existing test pass rate and sub-50ms execution latency.

---

## Architecture & File Structure

```
rules/
├── python/
│   ├── fastapi.yaml     # FastAPI sources, sinks, sanitizers
│   └── django.yaml      # Django ORM sinks and request sources
├── invariants/
│   └── cwe-862.yaml     # Invariant rules for sensitive actions and required guards
└── mappings/
    └── mitre.json       # Updated with CWE-862 / CWE-287 mappings
src/
├── ir/
│   ├── mod.rs           # Extended FunctionIr with decorators and route_info
│   └── parser.rs        # Extract decorators and route parameters
├── rules/
│   ├── model.rs         # InvariantRule, GuardPattern, Kind::Invariant
│   └── loader.rs        # Load invariant rules
├── engine/
│   ├── mod.rs
│   └── invariants.rs    # NEW: Guard invariant evaluation engine
└── report/
    └── mod.rs           # CWE-862 report rendering
```

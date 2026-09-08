# Implementation Plan: State & CSRF Invariants (Phase 7 Track A)

## Architecture Overview

```
rules/invariants/cwe-352.yaml
rules/invariants/cwe-798.yaml ──┐
rules/mappings/mitre.json     ──┼──> rules::loader ──> RuleSet.invariant_rules
                                │
SourceFile (IR with routes)   ──┴──> engine::invariants ──> Vec<Finding> (CWE-352, CWE-798)
```

## Detailed Steps

1. **Rule Definitions & MITRE Taxonomies**:
   - Create `rules/invariants/cwe-352.yaml` for CSRF exemptions.
   - Create `rules/invariants/cwe-798.yaml` for hardcoded secrets.
   - Update `rules/mappings/mitre.json` with `CWE-352` (CAPEC-62 -> T1204/T1189) and `CWE-798` (CAPEC-191/CAPEC-70 -> T1552/T1078).

2. **Invariant Rule Target Extension**:
   - In `src/rules/model.rs`, support `InvariantTarget` / `Pattern` for `decorator` (e.g. `@csrf_exempt`) and `secret_assignment` / `Call` / `Parameter`.

3. **Engine Evaluation**:
   - In `src/engine/invariants.rs`:
     - Evaluate `@csrf_exempt` on route handlers and check if guards are satisfied (`CWE-352`).
     - Detect non-trivial string literals assigned to secret identifiers (`API_KEY`, `SECRET_KEY`, `PASSWORD`, `AUTH_TOKEN`, `TOKEN`, `PRIVATE_KEY`) or passed into credential parameters (`password=...`, `key=...`) (`CWE-798`).

4. **Integration Tests**:
   - `tests/integration/us1_csrf_exemption_detection.rs`
   - `tests/integration/us2_hardcoded_secrets_detection.rs`
   - `tests/integration/us3_csrf_guarded_no_finding.rs`

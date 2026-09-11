# Design Specification: Asynchronous Event-Loop Dataflows & Advanced Sanitizer Matrix (Phase 15)

**Feature**: Phase 15 — Asynchronous Event-Loop Dataflows & Advanced Sanitizer Resilience  
**Date**: 2026-09-11  
**Status**: Approved Specification  
**Document**: `docs/superpowers/specs/2026-09-11-async-event-loop-and-sanitizers-design.md`  

---

## 1. Overview & Objective

Modern web applications across Python, JavaScript/TypeScript, and Go rely heavily on asynchronous event loops (`asyncio`, `Promises`, `goroutines`/`channels`) and sophisticated input sanitization (regex guards, allowlist lookups, path canonicalization).

Traditional SAST scanners fail on two fronts:
1. **Async Call-Graph Disconnection**: They drop taint when data crosses task boundaries (`asyncio.create_task`, `Promise.all`, `go func()`), yielding false negatives.
2. **Sanitizer Blindness & Flawed Filter Confusion**: They either fail to recognize valid defensive guards (yielding false positives) or treat incomplete single-pass replaces (`replace("../", "")`) as sanitizers (yielding false negatives).

This feature delivers:
1. **Asynchronous & Event-Loop Dataflow Tracking**:
   - Python: `asyncio.gather`, `asyncio.create_task`, `async for`, coroutine call sites.
   - JS/TS: `Promise.all`, `.then()`, `await` expressions.
   - Go: `go func(...)` asynchronous invocations and channel transfers (`ch <- data`, `<-ch`).
2. **Advanced Sanitizer & Guard Resilience**:
   - Set and dictionary allowlist membership validation (`if x in ALLOWLIST:`).
   - Anchored regular expression validation guards (`if re.match(r"^[a-zA-Z0-9_-]+$", x):`).
   - Flawed filter evasion awareness (ensuring single-pass `replace("../", "")` does not clear `CWE-022` path traversal taint).
3. **Strict Zero-Degradation Guarantee**: Maintains sub-second performance (~21ms) across async codebases.

---

## 2. Architecture & Engine Extensions

### 2.1 Async Call-Graph & Task Dispatch Lowering
1. **Python (`src/ir/parser.rs`)**:
   - In `asyncio.create_task(coro(arg))` and `asyncio.gather(*tasks)`: extract inner coroutine call sites and lower them as standard call instructions in the IR CFG.
2. **JavaScript & TypeScript (`src/ir/javascript.rs`)**:
   - In `Promise.all([p1, p2])`: traverse array elements and connect argument dataflows.
   - In `.then((res) => ...)`: forward promise resolved value to continuation callback parameter.
3. **Go (`src/ir/golang.rs`)**:
   - In `go func_call(args...)`: lower the goroutine call target as an interprocedural call site.
   - In channel expressions `ch <- val` and `val := <-ch`: associate channel variable with payload taint in the IR dataflow environment.

### 2.2 Guard Predicates: Allowlist & Regex Recognition
1. **Allowlist Membership (`src/engine/invariants.rs` & `src/engine/propagate.rs`)**:
   - When control-flow evaluates `if x in ALLOWED_SET:` or `if ALLOWED_MAP.contains_key(x):`, evaluate branch predicate and clear taint for `x` along the `true` successor branch.
2. **Anchored Regex Matching**:
   - When condition matches `re.match(r"^[a-zA-Z0-9_-]+$", x)` or `regex.test(x)`: clear injection taint (`CWE-089`, `CWE-078`, `CWE-022`, `CWE-079`) along the successful branch.
3. **Flawed Filter Evasion Trap**:
   - Explicitly verify that naïve `str.replace("../", "")` or `re.sub("../", "", x)` is NOT registered as a valid `CWE-022` sanitizer.

---

## 3. Verification & Testing Strategy

1. **Unit & Contract Tests**:
   - `test_python_asyncio_task_and_gather_propagation`
   - `test_javascript_promise_all_and_then_propagation`
   - `test_golang_goroutine_and_channel_propagation`
   - `test_allowlist_membership_sanitization`
   - `test_anchored_regex_guard_sanitization`
   - `test_flawed_replace_retains_cwe022_taint`
2. **Synth Corpus Benchmarks**:
   - Full evaluation against `corpus/sanitizers/` and `specs/019-async-event-loop-depth`.

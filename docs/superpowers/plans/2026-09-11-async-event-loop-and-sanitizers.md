# Phase 15: Asynchronous Event-Loop Dataflows & Advanced Sanitizer Resilience Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement full dataflow propagation across asynchronous task boundaries (Python `asyncio.gather`/`create_task`, JS/TS `Promise.all`/`.then()`, Go `go func()`/`chan`), model allowlist and anchored regex branch guards, and ensure flawed filters (`replace("../", "")`) retain vulnerability status.

**Architecture:** Extend AST-to-IR lowerings in `src/ir/parser.rs`, `src/ir/javascript.rs`, and `src/ir/golang.rs` to recognize async call targets and channel bindings. Enhance branch guard evaluator in `src/engine/propagate.rs` to recognize collection membership (`in`) and regex matches (`re.match`), and verify sanitizer rule correctness in `rules/`.

**Tech Stack:** Rust, Tree-Sitter (`tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript`, `tree-sitter-go`), SARIF v2.1.0.

## Global Constraints
- All paths MUST be relative repository paths (no hardcoded `/home/bill/src/...` strings).
- Strictly maintain sub-second scan speeds (< 25ms on benchmark suites).
- 100% test pass rate with 0 clippy warnings.

---

### Task 1: Asynchronous Event-Loop Dataflow Lowering (Python, JS/TS, Go)

**Files:**
- Modify: `src/ir/parser.rs`
- Modify: `src/ir/javascript.rs`
- Modify: `src/ir/golang.rs`
- Test: `tests/integration/test_async_event_loop_dataflows.rs`

- [ ] **Step 1: Write the failing tests for async propagation**

Create `tests/integration/test_async_event_loop_dataflows.rs` testing Python `asyncio.gather`/`create_task`, JS `Promise.all`/`.then()`, and Go `go func()` channel passing.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_async_event_loop_dataflows`

- [ ] **Step 3: Implement async lowerings in IR adapters**

Update `src/ir/parser.rs`, `src/ir/javascript.rs`, and `src/ir/golang.rs` to extract inner call targets from async dispatchers and channel transfers.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_async_event_loop_dataflows`

- [ ] **Step 5: Commit**

```bash
git add src/ir/parser.rs src/ir/javascript.rs src/ir/golang.rs tests/integration/test_async_event_loop_dataflows.rs Cargo.toml
git commit -m "feat(ir): implement async task, promise, and goroutine dataflow lowerings (Phase 15)"
```

---

### Task 2: Advanced Sanitizer Guards & Flawed Filter Resilience

**Files:**
- Modify: `src/engine/propagate.rs`
- Modify: `rules/python/cwe-022.yaml`
- Modify: `rules/javascript/cwe-022.yaml`
- Modify: `rules/go/cwe-022.yaml`
- Test: `tests/integration/test_sanitizer_resilience.rs`

- [ ] **Step 1: Write the failing test for sanitizer guards & flawed replace retention**

Create `tests/integration/test_sanitizer_resilience.rs` testing:
1. `if x in ALLOWLIST:` clearing injection taint.
2. `if re.match(r"^[a-zA-Z0-9_-]+$", x):` clearing injection taint.
3. `x.replace("../", "")` retaining `CWE-022` taint and triggering finding.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_sanitizer_resilience`

- [ ] **Step 3: Implement branch guard recognizers and verify rules**

In `src/engine/propagate.rs`:
1. Recognize membership tests in conditional branches.
2. Recognize anchored regex match methods (`match`, `test`, `is_match`).
3. Ensure single-pass string replace is not treated as a sanitizer for path traversal.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_sanitizer_resilience`

- [ ] **Step 5: Commit**

```bash
git add src/engine/propagate.rs rules/ tests/integration/test_sanitizer_resilience.rs Cargo.toml
git commit -m "feat(engine): implement allowlist membership, regex guards, and flawed filter traps (Phase 15)"
```

---

### Task 3: Comprehensive End-to-End Verification & Backlog Updates

**Files:**
- Create: `tests/integration/us15_async_and_sanitizers_e2e.rs`
- Modify: `docs/BACKLOG.md`
- Modify: `docs/CHANGELOG.md`
- Test: Full test suite (`cargo test`)

- [ ] **Step 1: Write end-to-end integration test**
- [ ] **Step 2: Run full test suite & clippy (`cargo test && cargo clippy --all-targets -- -D warnings`)**
- [ ] **Step 3: Update `docs/BACKLOG.md` and `docs/CHANGELOG.md`**
- [ ] **Step 4: Commit and sync**

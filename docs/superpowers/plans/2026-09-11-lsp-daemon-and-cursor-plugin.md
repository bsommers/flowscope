# Phase 22: Flowscope LSP Daemon & Cursor/VS Code Plugin Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a Language Server Protocol (LSP) daemon (`flowscope lsp`) in pure Rust providing real-time in-editor security diagnostics and code actions, alongside a first-class Cursor and VS Code extension in `editors/cursor-vscode/`.

**Architecture:**
- `src/lsp/protocol.rs`: Strongly-typed LSP structures (`Position`, `Range`, `Diagnostic`, `CodeAction`, `WorkspaceEdit`).
- `src/lsp/handler.rs`: In-memory document buffer state, incremental AST parsing, and intraprocedural taint propagation.
- `src/lsp/mod.rs`: JSON-RPC framing and main stdio loop.
- `src/cli/mod.rs`: Subcommand `flowscope lsp`.
- `editors/cursor-vscode/`: Extension client for Cursor and VS Code.

**Tech Stack:** Rust, `serde`, `serde_json`, TypeScript, VS Code Language Client API.

## Global Constraints
- All paths MUST be relative repository paths (no hardcoded `/home/bill/src/...` strings).
- Strictly maintain sub-15ms keystroke latency on in-memory buffers.
- 100% test pass rate with 0 clippy warnings.

---

### Task 1: LSP Protocol Types & JSON-RPC Framing

**Files:**
- Create: `src/lsp/protocol.rs`
- Create: `src/lsp/mod.rs`
- Test: `tests/contract/test_lsp_server.rs`

- [ ] **Step 1: Write failing contract test for JSON-RPC `initialize` & `shutdown`**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement LSP types and JSON-RPC loop in `src/lsp/`**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Commit**

---

### Task 2: In-Memory Document Analysis, Diagnostics & Code Actions

**Files:**
- Create: `src/lsp/handler.rs`
- Modify: `src/lsp/mod.rs`
- Modify: `src/cli/mod.rs`
- Test: `tests/integration/test_lsp_integration.rs`

- [ ] **Step 1: Write failing integration test for `didOpen`, `didChange`, and `codeAction`**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement handler and real-time taint analysis in `src/lsp/handler.rs`**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Commit**

---

### Task 3: Cursor & VS Code Extension Scaffolding & Documentation

**Files:**
- Create: `editors/cursor-vscode/package.json`
- Create: `editors/cursor-vscode/tsconfig.json`
- Create: `editors/cursor-vscode/src/extension.ts`
- Create: `editors/cursor-vscode/README.md`
- Modify: `docs/CHANGELOG.md`
- Modify: `docs/BACKLOG.md`
- Modify: `README.md`

- [ ] **Step 1: Scaffold TypeScript extension for Cursor / VS Code**
- [ ] **Step 2: Add installation and configuration docs for Cursor, VS Code, and Neovim/Zed**
- [ ] **Step 3: Run full test suite & clippy**
- [ ] **Step 4: Commit and sync remotes**

# Design Specification: Flowscope Language Server Protocol (LSP) Daemon & Cursor / VS Code Plugin

**Feature**: Phase 22 — Language Server Protocol (LSP) Daemon & Editor Integrations  
**Date**: 2026-09-11  
**Status**: Approved Specification  
**Document**: `docs/superpowers/specs/2026-09-11-lsp-daemon-and-cursor-plugin-design.md`  

---

## 1. Overview & Objective

Flowscope's sub-25ms analysis speed enables a revolutionary capability: **live, real-time taint analysis in the editor as code is being typed**.

Traditional SAST engines require running CLI batch scans or waiting minutes for CI jobs. By implementing the standard Language Server Protocol (LSP v3.17) in pure Rust, Flowscope can run directly inside **Cursor**, **VS Code**, **Neovim**, **Zed**, and **Sublime Text**, giving developers instant feedback with inline vulnerability diagnostics, taint provenance hover tooltips, and one-click quick-fixes.

### Goals
1. **Pure-Rust LSP Server (`flowscope lsp`)**:
   - Stdio JSON-RPC transport with zero heavy external dependencies.
   - Handles `initialize`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/codeAction`, and `shutdown`/`exit`.
   - Real-time in-memory buffer analysis (< 15ms per keystroke).
2. **Diagnostics & Rich Dataflows**:
   - Publishes `textDocument/publishDiagnostics` with CWE ID, description, severity level, and code flow path details.
3. **Quick-Fix Code Actions (`textDocument/codeAction`)**:
   - Proposes inline suppression comments (`# flowscope: ignore[CWE-078]`, `// flowscope: ignore[CWE-078]`).
   - Proposes standard library sanitizers (`shlex.quote`, `html.escape`, `filepath.Clean`).
4. **First-Class Cursor & VS Code Extension (`editors/cursor-vscode/`)**:
   - Packaged extension connecting to local `flowscope` binary or bundled executable.

---

## 2. Architecture & Protocol Design

```
+-------------------------------------------------------------+
|               IDE / Editor (Cursor / VS Code)              |
|                                                             |
|  +------------------------+      +------------------------+ |
|  |  Inline Diagnostics    |      |  Quick-Fix Actions     | |
|  |  (Red squiggly on sink)|      |  (Insert Sanitizer)    | |
|  +------------------------+      +------------------------+ |
+------------------------------▲------------------------------+
                               │ stdio JSON-RPC
                               ▼
+-------------------------------------------------------------+
|                 Flowscope LSP Daemon (Rust)                 |
|                                                             |
|  +---------------------+        +------------------------+  |
|  | JSON-RPC Transport  | <----> | In-Memory Document Map |  |
|  +---------------------+        +------------------------+  |
|             │                               │               |
|             ▼                               ▼               |
|  +---------------------+        +------------------------+  |
|  | Incremental IR      | -----> | Intraprocedural Taint  |  |
|  | Parser (TS / Python)|        | Engine (Sub-15ms)      |  |
|  +---------------------+        +------------------------+  |
+-------------------------------------------------------------+
```

### 2.1 JSON-RPC Wire Format & Dispatch
The LSP daemon communicates over `stdin`/`stdout` using standard HTTP-like header frames:
```http
Content-Length: <bytes>\r\n
\r\n
{"jsonrpc":"2.0","method":"...","params":{...}}
```

Supported Methods:
- `initialize`: Returns capabilities (`textDocumentSync: 1` (Full), `codeActionProvider: true`).
- `initialized`: No-op notification.
- `textDocument/didOpen`: Ingests buffer content, triggers analysis, sends `publishDiagnostics`.
- `textDocument/didChange`: Updates in-memory buffer, re-analyzes, sends updated `publishDiagnostics`.
- `textDocument/didSave`: Re-evaluates file on disk.
- `textDocument/didClose`: Clears diagnostics (`publishDiagnostics` with empty array).
- `textDocument/codeAction`: Returns `CodeAction` quick-fixes for diagnostics under cursor.
- `shutdown` / `exit`: Clean daemon lifecycle termination.

---

## 3. Directory Layout

```
flowscope/
├── src/
│   ├── lsp/
│   │   ├── mod.rs             # LSP Server loop, JSON-RPC router
│   │   ├── protocol.rs        # LSP types (Position, Range, Diagnostic, CodeAction)
│   │   └── handler.rs         # In-memory document manager & taint analyzer
│   └── cli/
│       └── mod.rs             # CLI router including `lsp` subcommand
├── editors/
│   └── cursor-vscode/
│       ├── package.json       # Extension manifest
│       ├── tsconfig.json      # TypeScript compiler config
│       ├── src/
│       │   └── extension.ts   # VS Code / Cursor language client activator
│       └── README.md          # Installation and usage instructions
└── tests/
    ├── contract/
    │   └── test_lsp_server.rs # JSON-RPC protocol contract tests
    └── integration/
        └── test_lsp_integration.rs # Real-time buffer linting tests
```

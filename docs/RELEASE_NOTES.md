# Flowscope v0.4.0 Release Notes

**Release Version:** `v0.4.0`  
**Release Date:** September 11, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.0** brings three major leaps forward:
1. **Language Server Protocol (LSP 3.17) Daemon & Cursor / VS Code Extension**: Sub-15ms live keystroke taint linting and one-click quick-fixes directly in modern code editors.
2. **Asynchronous Event-Loop & Advanced Sanitizer Engine**: Full control-flow depth tracking across asynchronous task boundaries (`asyncio`, `Promises`, `goroutines`/channels) and resilience against flawed sanitizers.
3. **Automated Multi-Architecture Distribution**: Pre-compiled binaries for Linux (x86_64, aarch64, musl), macOS (Apple Silicon & Intel), and Windows, alongside an official Homebrew tap and universal one-line installer.

---

## 🚀 Key Highlights & New Capabilities

### 1. Robust Location-Independent Execution & Real-World Codebase Scanning
- **Executable Ancestor Path Resolution**: `flowscope scan` dynamically searches `current_exe()` ancestor paths to resolve default detection rules, MITRE mappings, and invariants when executed from any working directory.
- **Dependency & Cache Directory Pruning**: Built-in exclusion of non-source artifacts (`node_modules`, `venv`, `.venv`, `.git`, `build`, `target`, `dist`), preventing stack overflows and accelerating full repository scans.
- **Real-World Functional Test Suite**: Added `tests/integration/test_real_world_repositories.rs` to validate real production codebases (including `hivemq-metrics-extension`, `floppy-music`, `voicebox`, and `gods-eye-view`).

### 2. Real-Time IDE Security Linting via LSP (`flowscope lsp`)
- **Stdio JSON-RPC 2.0 / LSP 3.17 Daemon**: Embedded, high-performance daemon analyzing active editor buffers with zero disk writes.
- **Ultra-Low Keystroke Latency (< 15ms)**: Instant feedback on buffer updates (`textDocument/didChange`) without stalling editor responsiveness.
- **One-Click Quick-Fix Suppressions**: Context-aware code actions proposing inline `# flowscope: ignore[CWE-XXX]` (Python) and `// flowscope: ignore[CWE-XXX]` (JS/TS/Go) comment annotations.
- **Cursor & VS Code Extension**: First-class extension in [`editors/cursor-vscode`](../editors/cursor-vscode) with auto-managed daemon lifecycle and status bar diagnostics.
- **Universal Editor Support**: Ready-to-use configurations for Cursor, VS Code, Neovim (`nvim-lspconfig`), Zed, and Helix. *(See [LSP How-To Guide](LSP_HOWTO.md)).*

### 2. Asynchronous Event-Loop & Task Propagation (Phase 15)
- **Python `asyncio`**: Tracks taint across `asyncio.create_task`, `asyncio.gather`, `asyncio.ensure_future`, `asyncio.run`, `asyncio.to_thread`, and `loop.run_until_complete`.
- **JavaScript & TypeScript `Promise` Chains**: Models `.then()`, `.catch()`, and `.finally()` callback unwrapping and `Promise.all([p1, p2])` array handling.
- **Go Goroutines & Channels**: Captures asynchronous worker dispatch (`go worker(payload)`) and channel write/read dataflow (`ch <- payload; val := <-ch`).

### 3. Advanced Branch Guard Validation & Flawed Sanitizer Traps
- **Allowlist Containment Checks**: Neutralizes injection taint when validated via membership guards (`if x in ALLOWED:`, `ALLOWED.contains(x)`, `ALLOWED.has(x)`).
- **Anchored Regular Expressions**: Identifies valid input guards using anchored regex checks (`re.match`, `RegExp.test`, `regexp.MatchString`).
- **Flawed Sanitizer Filter Traps**: Preserves `CWE-022` path traversal vulnerabilities when insecure single-pass replacements (`replace("../", "")`) are detected.

### 4. Release Automation & Universal Installation
- **Universal One-Line Installer**:
  ```bash
  curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash
  ```
- **Official Homebrew Tap**:
  ```bash
  brew install nonontic/tap/flowscope
  ```
- **Automated Matrix Release Workflow**: GitHub Actions workflow automatically builds, archives, and computes SHA-256 checksums across 6 target platforms on release tags.

---

## 📦 Upgrading & Getting Started

To update existing installations:
```bash
# Via Universal Installer
curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash

# Via Homebrew
brew upgrade flowscope

# Via Cargo
cargo install --git https://github.com/bsommers/flowscope.git --force
```

To launch the real-time IDE daemon:
```bash
flowscope lsp
```

---

## 📚 Documentation & Links

- 📖 **[LSP Daemon How-To Guide](LSP_HOWTO.md)**: Editor configurations and setup.
- 📖 **[CLI Reference Manual](CLI_REFERENCE.md)**: All CLI commands, options, and flags.
- 🔄 **[CI/CD & Developer Integrations](INTEGRATIONS.md)**: GitHub Actions, pre-commit, and baseline gating.
- 📋 **[Full Changelog](CHANGELOG.md)**: Detailed commit-level change log.

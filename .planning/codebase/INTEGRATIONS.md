# External Integrations

**Analysis Date:** 2026-10-16

## APIs & External Services

**LLM Remediation Providers (`flowscope fix --ai` / `flowscope pr --ai`):**
- OpenAI Chat Completions API (`https://api.openai.com/v1/chat/completions`) - Optional AI-assisted vulnerability patch generation (`src/remediation/provider/openai.rs`)
  - SDK/Client: `ureq` 2.12.1 (`serde_json` payload, default model `gpt-4o-mini`)
  - Auth: `OPENAI_API_KEY` (Bearer token in `authorization` header)
- Anthropic Messages API (`https://api.anthropic.com/v1/messages`) - Optional AI-assisted vulnerability patch generation (`src/remediation/provider/anthropic.rs`)
  - SDK/Client: `ureq` 2.12.1 (`anthropic-version: 2023-06-01`, default model `claude-3-5-sonnet-20241022`)
  - Auth: `ANTHROPIC_API_KEY` (`x-api-key` header)
- Google Gemini API (`https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent`) - Optional AI-assisted vulnerability patch generation (`src/remediation/provider/gemini.rs`)
  - SDK/Client: `ureq` 2.12.1 (default model `gemini-1.5-flash`)
  - Auth: `GEMINI_API_KEY` (`x-goog-api-key` header; never passed in query string to prevent URL error leaks)
- Ollama Local Server (`{OLLAMA_HOST}/api/generate`) - Local LLM patch generation (`src/remediation/provider/ollama.rs`)
  - SDK/Client: `ureq` 2.12.1 (default model `llama3`, default host `http://localhost:11434`)
  - Auth: None (`OLLAMA_HOST` optional env var)
- Note: All network LLM providers in `src/remediation/provider/` currently capture raw text and return `unparsed_response_error`; offline deterministic `MockProvider` (`--provider mock`) is used for automated patch verification (`src/remediation/provider/mod.rs`).

**Source Control & Pull Request Automation:**
- GitHub REST API (`https://api.github.com/repos/{owner}/{repo}/pulls`) & GitHub CLI (`gh pr create`) - Automated remediation pull request creation when running `flowscope pr --create-pr` (`src/report/pr.rs`)
  - SDK/Client: `gh` CLI subprocess (overridable via `FLOWSCOPE_GH_BIN`), with automatic fallback to `ureq` 2.12.1 HTTP POST against GitHub REST API if `gh` is not installed
  - Auth: `GH_TOKEN` or `GITHUB_TOKEN` (Bearer token)
- Git CLI (`git`) - Subprocess integration for remote repository shallow cloning (`git clone --depth 1`), commit SHA resolution (`git rev-parse HEAD`), branch creation, `git apply` patching, and `git push` (`src/git/mod.rs`, `src/cli/pr.rs`, `src/report/pr.rs`)
  - SDK/Client: `std::process::Command::new("git")`
  - Auth: Inherits host Git credentials / SSH agent

**IDE & Language Server Protocol:**
- LSP 3.17 over stdio JSON-RPC 2.0 (`flowscope lsp`) - Real-time in-memory taint analysis and quick-fix code actions for Cursor, VS Code, Neovim, Zed, and Helix (`src/lsp/mod.rs`, `src/lsp/handler.rs`, `editors/cursor-vscode/src/extension.ts`)

**Cross-Service Contract Ingestion (Offline):**
- OpenAPI v2/v3 (`.json`, `.yaml`, `.yml`) and gRPC Protocol Buffers (`.proto`) - Parsed locally to link cross-service HTTP/gRPC client calls to service handlers (`src/contracts/openapi.rs`, `src/contracts/grpc.rs`, `src/engine/services.rs`)

## Data Storage

**Databases:**
- None (stateless execution; no SQL/NoSQL database dependencies)

**File Storage:**
- Local filesystem only:
  - Rule definitions and MITRE mappings read from `rules/` (`src/rules/loader.rs`)
  - Project-local custom framework models read from `.flowscope/models/` or `--models-dir` (`src/cli/model.rs`)
  - Baseline SARIF files read/written via `--baseline` / `--output` (`.flowscope/baseline.sarif`)
  - Ephemeral remote Git clones created in OS temp dir (`std::env::temp_dir()/flowscope_git_*`) and cleaned up via `Drop` (`src/git/mod.rs`)

**Caching:**
- Local JSON file cache at `.flowscope/summary-cache.json` (schema v3, overridable via `FLOWSCOPE_CACHE_DIR`) mapping `XxHash64` AST/callee hashes to computed `FunctionSummary` records (`src/engine/cache.rs`)

## Authentication & Identity

**Auth Provider:**
- None (local CLI tool and stdio LSP server)
- Outbound API calls authenticate via environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GH_TOKEN`, `GITHUB_TOKEN`), with secret redaction enforced on error messages >= 8 chars via `redact_secrets()` in `src/remediation/provider/mod.rs`

## Monitoring & Observability

**Error Tracking:**
- None (air-gapped execution; zero telemetry or crash reporting)

**Logs:**
- Standard error (`eprintln!`) for CLI warnings, per-file parse errors, and optional cache debug logs (`FLOWSCOPE_DEBUG_CACHE`)
- SARIF v2.1.0 `invocations[].toolExecutionNotifications` for structured reporting of partial scan failures and interprocedural coverage gaps (`src/sarif/serialize.rs`)

## CI/CD & Deployment

**Hosting:**
- Distributed as standalone multi-architecture archives via GitHub Releases (`.github/workflows/release.yml`), universal shell installer (`scripts/install.sh`), Homebrew tap formula (`packaging/homebrew/flowscope.rb`), and reusable GitHub Action (`action.yml`)

**CI Pipeline:**
- GitHub Actions (`.github/workflows/`):
  - `.github/workflows/flowscope-scan.yml` - Builds Flowscope, scans repository, and uploads SARIF to GitHub Code Scanning via `github/codeql-action/upload-sarif@v3`
  - `.github/workflows/bench.yml` - Runs 15-trial benchmark stability gate enforcing latency `< 25.0ms` and Coefficient of Variation `CV <= 0.05`
  - `.github/workflows/release.yml` - Builds 6 target triples using `dtolnay/rust-toolchain@stable` and `cross`, packages archives with SHA-256 checksums, and publishes via `softprops/action-gh-release@v2`
- Pre-commit framework integration defined in `.pre-commit-hooks.yaml`

## Environment Configuration

**Required env vars:**
- None required for core scanning, reporting, or LSP operation
- Optional credentials for external integrations:
  - `GH_TOKEN` / `GITHUB_TOKEN` (for `flowscope pr --create-pr` and `scripts/install.sh` private repo downloads)
  - `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_HOST` (for LLM remediation providers in `src/remediation/provider/`)

**Secrets location:**
- Environment variables injected at runtime or via GitHub Actions `secrets.GITHUB_TOKEN`; never stored on disk

## Webhooks & Callbacks

**Incoming:**
- None

**Outgoing:**
- None (except explicit user-initiated `flowscope pr --create-pr` calls to GitHub REST API and `flowscope fix --ai` calls to configured LLM endpoints)

---

*Integration audit: 2026-10-16*

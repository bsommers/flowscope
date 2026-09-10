# Implementation Plan: AI-Assisted Code Remediation Coordinator (Phase 13 / Spec 021)

See the full implementation plan at [`docs/superpowers/plans/2026-09-09-ai-assisted-code-remediation.md`](../../docs/superpowers/plans/2026-09-09-ai-assisted-code-remediation.md).

## Summary of Phases

1. **Phase 1: Dependency Setup & Sub-Graph Context Extraction**
   - Add `ureq` (2.12 / JSON sync HTTP) to `Cargo.toml`.
   - Implement `src/remediation/context.rs` to extract isolated dataflow sub-graphs (sources, intermediate steps, sinks, enclosing functions, module imports) for Python, JavaScript, and TypeScript.
2. **Phase 2: Pluggable LLM Provider Trait & Implementations**
   - Implement `LlmProvider` trait and request/response structures in `src/remediation/provider/mod.rs`.
   - Implement `MockProvider` (offline/test/export), `AnthropicProvider`, `OpenAiProvider`, `GeminiProvider`, and `OllamaProvider`.
3. **Phase 3: Deterministic In-Memory Sandboxed Re-Verification Loop & Auto-Retry**
   - Implement `src/remediation/verify.rs` with `RemediationCoordinator`.
   - Re-evaluate candidate patches against in-memory copies using `ScanRun`.
   - Implement auto-retry feedback loop (up to 3 attempts) returning residual dataflow traces on failure.
4. **Phase 4: Polyglot Remediation (Python, JavaScript, TypeScript)**
   - Validate and test multi-language vulnerability patch generation and re-verification.
5. **Phase 5: CLI & Interactive Wizard & SARIF Fixes**
   - Wire `--ai`, `--provider`, `--model`, `--export-patches-dir`, `--non-interactive` into `flowscope fix`.
   - Build interactive terminal wizard (`src/remediation/interactive.rs`) with `[y/r/e/s/q]` actions.
   - Populate SARIF v2.1.0 `result.fixes`.

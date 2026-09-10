# Tasks: specs/021-ai-assisted-code-remediation

## Phase 1: Dependency Setup & Sub-Graph Context Extraction
- [ ] T001: Add `ureq` (2.12.1) to `Cargo.toml` and create `src/remediation/mod.rs`
- [ ] T002: Implement `src/remediation/context.rs` to isolate vulnerable source-to-sink codeflow traces and enclosing functions
- [ ] T003: Author integration test `tests/integration/us1_ai_remediation_context.rs`

## Phase 2: Pluggable LLM Provider System
- [ ] T004: Define `LlmProvider` trait and request/response models in `src/remediation/provider/mod.rs`
- [ ] T005: Implement `MockProvider` in `src/remediation/provider/mock.rs` for deterministic testing and offline export
- [ ] T006: Implement `AnthropicProvider`, `OpenAiProvider`, `GeminiProvider`, and `OllamaProvider`

## Phase 3: Sandboxed Re-Verification Loop & Auto-Retry
- [ ] T007: Implement in-memory sandbox patch evaluator in `src/remediation/verify.rs`
- [ ] T008: Implement multi-round iterative auto-retry loop passing residual dataflow traces back to the model
- [ ] T009: Author integration test `tests/integration/us2_ai_remediation_reverification.rs`

## Phase 4: Polyglot Support (Python, JavaScript, TypeScript)
- [ ] T010: Validate sub-graph context extraction and patching for JavaScript & TypeScript Express/Next.js
- [ ] T011: Author integration test `tests/integration/us3_ai_remediation_polyglot_patches.rs`

## Phase 5: CLI Wizard, SARIF Fixes & Verification Gates
- [ ] T012: Implement colorized terminal diff viewer and interactive wizard in `src/remediation/interactive.rs`
- [ ] T013: Wire `--ai`, `--provider`, `--model`, `--export-patches-dir`, `--non-interactive` into `src/cli/fix.rs` and `src/cli/mod.rs`
- [ ] T014: Implement SARIF v2.1.0 `result.fixes` builder
- [ ] T015: Author integration test `tests/integration/us4_ai_remediation_sarif_fixes.rs`
- [ ] T016: Verify quality gates (`cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`)

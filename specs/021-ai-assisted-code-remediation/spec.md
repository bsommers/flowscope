# Feature Specification: AI-Assisted Code Remediation Coordinator (Phase 13 / Spec 021)

**Feature Path**: `specs/021-ai-assisted-code-remediation/spec.md`  
**Milestone**: `v0.3.6` (Phase 13)  
**Status**: Approved Design  
**Created**: 2026-09-09  

---

## 1. Overview & Problem Statement

Static Application Security Testing (SAST) engines identify vulnerabilities, but traditional tools offer no automated assistance for remediation or rely on naive template replacements that fail on real-world multi-file control flows.

The **AI-Assisted Code Remediation Coordinator** introduces an intelligent, deterministic patch synthesis engine to Flowscope that:
1. **Isolates the Vulnerability Sub-Graph**: Extracts minimal source-to-sink dataflow paths, enclosing functions, and relevant module imports without leaking entire codebases.
2. **Interfaces with Pluggable LLM Providers**: Supports major cloud providers (Anthropic Claude, OpenAI, Google Gemini), local models via Ollama, and an offline mock provider for air-gapped CI.
3. **Deterministically Re-Verifies Every Patch in Memory**: Automatically tests proposed patches against Flowscope's deterministic taint and invariant engine before presenting them to users.
4. **Auto-Retries with Error Diagnostics**: If a patch fails re-verification or contains syntax errors, provides residual dataflow traces back to the model for up to 3 iterative attempts.
5. **Interactive Developer Experience & SARIF Fixes**: Delivers a rich terminal wizard with side-by-side diffs, custom re-prompting, patch file export, and standard SARIF `fixes` generation.

---

## 2. User Stories & Acceptance Criteria

### User Story 1: Intelligent Polyglot Patch Generation (Priority: P1)
As a developer running Flowscope on a Python, JavaScript, or TypeScript codebase, I want Flowscope to generate a verified remediation patch for detected vulnerabilities so that I can resolve security flaws quickly without introducing bugs.

- **Scenario 1.1 (SQL Injection Fix)**: Given a Python finding with an f-string SQL query (`cursor.execute(f"SELECT ... {user_id}")`), when `flowscope fix --ai` is run, the coordinator proposes a parameterized query (`cursor.execute("SELECT ... %s", (user_id,))`) and verifies that the taint is eliminated.
- **Scenario 1.2 (Express Command Injection Fix)**: Given a TypeScript Express finding with `child_process.exec(cmd)`, the coordinator proposes using `child_process.execFile` or proper argument sanitization, verified by Flowscope's JS/TS engine.

### User Story 2: Sandboxed Deterministic Re-Verification & Auto-Retry Loop (Priority: P1)
As a security engineer, I want every proposed patch to be deterministically proven to resolve the specific vulnerability before being shown as "Verified", without risking false sense of security.

- **Scenario 2.1 (Verification Pass)**: When a candidate patch resolves the finding with 0 new findings introduced, Flowscope displays `[✓ VERIFIED RESOLVED]`.
- **Scenario 2.2 (Verification Retry Loop)**: If the model's initial patch fails to eliminate the taint or creates a syntax error, Flowscope captures the residual dataflow trace / compiler error and automatically re-prompts the model (up to 3 attempts).
- **Scenario 2.3 (Unresolved Warning)**: If all retry attempts fail to resolve the finding, Flowscope displays `[⚠️ UNVERIFIED: Finding Still Reproduces]` with the exact remaining dataflow path.

### User Story 3: Interactive Wizard & Headless CI Integration (Priority: P2)
As a developer, I want to interactively review diffs, re-prompt the model with custom instructions, or export `.patch` files without modifying my working tree unless approved.

- **Scenario 3.1 (Interactive Actions)**: The CLI wizard allows `[y]` to apply, `[r]` to re-prompt with custom instructions, `[e]` to export `.patch`, and `[s]` to skip.
- **Scenario 3.2 (SARIF Fixes Generation)**: When scanning with `--format sarif`, Flowscope embeds valid SARIF v2.1.0 `fixes` and `artifactChanges` objects.

---

## 3. Requirements

- **FR-001**: Sub-graph context extraction MUST include only the source-to-sink codeflow nodes, enclosing functions, and immediate imports.
- **FR-002**: Re-verification MUST run purely in-memory on cloned string buffers and NEVER write to the user's filesystem during verification.
- **FR-003**: The coordinator MUST support Anthropic, OpenAI, Gemini, Ollama, and Offline Mock providers.
- **FR-004**: The coordinator MUST support automatic multi-round retry (default: 3 rounds) with residual trace feedback.
- **FR-005**: All output patches MUST be optional and require explicit user consent (`y` or `--apply`) before updating physical files.

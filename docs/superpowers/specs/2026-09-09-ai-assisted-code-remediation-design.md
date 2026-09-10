# Design Specification: AI-Assisted Code Remediation Coordinator

**Specification Path**: `docs/superpowers/specs/2026-09-09-ai-assisted-code-remediation-design.md`  
**Feature Branch / Spec**: `specs/021-ai-assisted-code-remediation`  
**Milestone / Phase**: Phase 13 (`v0.3.6`)  
**Status**: Approved Design  
**Date**: 2026-09-09  

---

## 1. Executive Summary & Goals

Static Application Security Testing (SAST) engines typically stop at finding detection, leaving remediation burden entirely on developers. While Flowscope previously implemented static template-based auto-patching (`flowscope fix`), complex vulnerabilities involving multi-file call chains, architectural constraints, or custom library sanitizers require intelligent synthesis.

The **AI-Assisted Remediation Coordinator** integrates large language models (Claude, OpenAI, Gemini, local Ollama) into Flowscope to draft, iteratively refine, and **deterministically re-verify** security remediation patches.

### Core Guiding Principles:
1. **Sub-Graph Context Isolation**: Never pass entire files or whole repositories to the LLM. Extract the precise source-to-sink dataflow trace, enclosing functions, and relevant imported helper signatures.
2. **Deterministic Re-Verification Loop**: The LLM drafts patches; the deterministic Flowscope engine verifies them. A patch is only declared resolved if the physical sink taint is mathematically neutralized and zero new vulnerabilities are introduced.
3. **Multi-Round Auto-Retry with Feedback**: If an initial patch candidate fails verification or introduces a syntax error, the residual dataflow trace / compiler error is returned to the LLM for up to $N$ automatic iterative revisions ($N=3$ default).
4. **Safety & Zero Auto-Apply (Constitution Principle III)**: LLM output is always treated as an unverified proposal until validated. Code changes are never written to disk without explicit human confirmation in the interactive CLI wizard or explicit `--apply` invocation.

---

## 2. Architecture & Subsystems

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Flowscope Scan Engine                         │
│                    (SARIF Output / In-Memory Findings)                  │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. Sub-Graph Context Slicer (`src/remediation/context.rs`)              │
│    • Resolves finding source, intermediate hops, and sink locations.     │
│    • Extracts enclosing function ASTs and module-level imports.         │
│    • Generates token-efficient polyglot context (Python, JS, TS).       │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 2. Remediation Coordinator (`src/remediation/coordinator.rs`)           │
│    • Manages multi-round conversational state per finding.               │
│    • Dispatches prompts to configured `LlmProvider`.                    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ (Draft Patch Candidates)
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 3. Deterministic In-Memory Sandboxed Re-Verification Loop               │
│    (`src/remediation/verify.rs`)                                        │
│    • In-Memory patching of target source buffers (zero disk writes).    │
│    • IR Parsing (Python / Tree-sitter JS/TS) -> Checks syntax validity. │
│    • Re-runs deterministic `ScanRun::scan()`.                            │
│    • Verdict:                                                           │
│      ├── Resolved: Target finding gone & zero new findings.             │
│      └── Failed/SyntaxError: Capture residual trace & auto-retry.       │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 4. Interactive CLI Wizard & Output Formatters                           │
│    (`src/cli/fix.rs`, `src/remediation/interactive.rs`)                 │
│    • Side-by-side / colorized terminal diff viewer.                     │
│    • [y] Apply, [r] Re-prompt with custom input, [e] Export, [s] Skip.  │
│    • Populates standard SARIF `fixes` structures.                       │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Detailed Component Specifications

### 3.1 Sub-Graph Context Slicer (`src/remediation/context.rs`)

Extracts the minimal semantic context required for the LLM to understand and fix the vulnerability:

```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ContextTraceStep {
    pub file: PathBuf,
    pub line: usize,
    pub statement: String,
    pub description: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileCodeSlice {
    pub file: PathBuf,
    pub start_line: usize,
    pub end_line: usize,
    pub content: String,
    pub enclosing_function: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IsolatedFindingContext {
    pub cwe_id: String,
    pub cwe_title: String,
    pub message: String,
    pub language: String, // "python", "javascript", "typescript"
    pub target_files: Vec<PathBuf>,
    pub trace_steps: Vec<ContextTraceStep>,
    pub code_snippets: Vec<FileCodeSlice>,
    pub imports: Vec<String>,
    pub framework: Option<String>,
}
```

### 3.2 Pluggable LLM Provider Trait (`src/remediation/provider/mod.rs`)

```rust
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;

    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, RemediationError>;
}
```

#### Supported Providers:
- **`AnthropicProvider`**: Claude 3.5 Sonnet / Haiku via `ANTHROPIC_API_KEY`.
- **`OpenAiProvider`**: GPT-4o / GPT-4o-mini / o1 via `OPENAI_API_KEY`.
- **`GeminiProvider`**: Gemini 1.5 Pro / Flash / 2.0 via `GEMINI_API_KEY`.
- **`OllamaProvider`**: Local Ollama instance (`http://localhost:11434`) via `OLLAMA_HOST` and `OLLAMA_MODEL`.
- **`OfflineMockProvider`**: Deterministic mock provider that exports prompt packages to disk for testing and air-gapped CI.

### 3.3 Sandboxed Re-Verification Engine (`src/remediation/verify.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    VerifiedResolved,
    VerificationFailed {
        reason: String,
        residual_findings: Vec<Finding>,
    },
    SyntaxError {
        message: String,
        line: Option<usize>,
    },
}

pub struct PatchVerificationResult {
    pub status: VerificationStatus,
    pub attempts: usize,
    pub candidate_diff: String,
    pub patched_files: HashMap<PathBuf, String>,
}
```

#### Re-Verification Algorithm:
1. **Memory Isolation**: Create a cloned in-memory map of `HashMap<PathBuf, String>` from original source files.
2. **Patch Application**: Apply the candidate replacement or unified diff to the in-memory buffers.
3. **Syntax / AST Parsing**:
   - For Python: Run `ir::parser::parse_source(&source)`.
   - For JS/TS: Run `ir::javascript::parse_javascript_source(&source, is_typescript)`.
   - If parser emits an error, return `VerificationStatus::SyntaxError`.
4. **Deterministic Analysis**: Construct an in-memory `ScanRun` and run `engine::propagate::propagate_taint()` and invariant checks.
5. **Comparison**:
   - Check if any finding matching `(target_cwe, target_file, target_sink_line)` exists.
   - If absent AND total findings count <= baseline findings count, return `VerificationStatus::VerifiedResolved`.
   - Otherwise, return `VerificationStatus::VerificationFailed` with the remaining trace steps for the retry loop.

### 3.4 Multi-Round Auto-Retry Loop

When verification fails, the coordinator constructs an iterative refinement prompt:
```text
System: You are an expert software security engineer.
The previous patch candidate failed verification with the following error/residual dataflow trace:
[RESIDUAL TRACE / SYNTAX ERROR]
Please revise the patch to eliminate the taint propagation while preserving intended application functionality.
Output only the modified code block or unified diff.
```
The loop runs for up to $N$ rounds (default: 3).

### 3.5 Interactive CLI Wizard (`src/cli/fix.rs` & `src/remediation/interactive.rs`)

```bash
# Interactive AI remediation
flowscope fix --ai [PATHS]... [--provider <openai|anthropic|gemini|ollama|offline>] [--model <name>]

# Target specific finding
flowscope fix --ai --sarif report.sarif --finding <IDX>

# Headless CI mode exporting verified patch files
flowscope fix --ai --export-patches-dir ./patches/ --non-interactive

# Dry-run
flowscope fix --ai --dry-run
```

---

## 4. SARIF `fixes` Specification

Flowscope populates SARIF v2.1.0 `result.fixes` elements:
```json
{
  "ruleId": "CWE-089",
  "message": { "text": "SQL Injection in get_user_profile" },
  "fixes": [
    {
      "description": { "text": "Use parameterized query tuple instead of string interpolation" },
      "artifactChanges": [
        {
          "artifactLocation": { "uri": "routes/users.py" },
          "replacements": [
            {
              "deletedRegion": { "startLine": 41, "endLine": 42 },
              "insertedContent": { "text": "    query = \"SELECT * FROM users WHERE id = ?\"\n    return db.cursor().execute(query, (user_id,)).fetchall()\n" }
            }
          ]
        }
      ]
    }
  ]
}
```

---

## 5. Implementation Phases & Tasks

- **Phase 1: Sub-Graph Context Extraction (`src/remediation/context.rs`)**
  - Extract physical source-to-sink steps from finding `CodeFlow`.
  - Slice enclosing function AST and imports for Python, JavaScript, and TypeScript.
- **Phase 2: LLM Provider Trait & Implementations (`src/remediation/provider/`)**
  - Implement `LlmProvider` trait.
  - Implement Anthropic, OpenAI, Gemini, Ollama, and OfflineMock providers.
  - Add API key / endpoint resolution and HTTP client handling (`ureq` / `reqwest`).
- **Phase 3: Sandboxed Re-Verification Loop (`src/remediation/verify.rs`)**
  - Implement in-memory file buffer patching.
  - Implement syntax validation and deterministic `ScanRun` re-evaluation.
  - Implement auto-retry feedback loop (up to 3 attempts).
- **Phase 4: CLI & Interactive Wizard (`src/cli/fix.rs`, `src/remediation/interactive.rs`)**
  - Connect `--ai`, `--provider`, `--model`, `--export-patches-dir` flags.
  - Build interactive terminal diff view with `[y] Apply`, `[r] Re-prompt`, `[e] Export`, `[s] Skip`.
  - Add SARIF `fixes` generation.
- **Phase 5: Integration Testing & Verification**
  - Comprehensive unit and integration test suite covering context isolation, re-verification pass/fail, auto-retries, syntax error recovery, and polyglot patching.

---

## 6. Success Metrics & Verification Gates

1. **Precision**: 100% of patches marked `VerifiedResolved` must eliminate the physical sink finding in Flowscope's deterministic engine.
2. **Safety**: 0 files modified on disk without explicit user approval (`y` or `--apply`).
3. **Polyglot**: Verified support across Python, JavaScript, and TypeScript.
4. **Performance & Cleanliness**: 0 warnings on `cargo clippy --all-targets -- -D warnings`, clean `cargo fmt --check`, and 100% pass rate across test suites.

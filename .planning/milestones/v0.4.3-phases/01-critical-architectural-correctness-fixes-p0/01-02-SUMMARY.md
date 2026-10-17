---
phase: 01-critical-architectural-correctness-fixes-p0
plan: 02
subsystem: remediation-providers
tags: [remediation, llm-providers, json-parsing, openai, anthropic, gemini, ollama]

# Dependency graph
requires:
  - phase: 01-01
    provides: "Polyglot syntax verification gate in remediation::verify::check_syntax"
provides:
  - "Shared JSON patch candidate parser (strip_markdown_code_fence, parse_patch_candidates_from_text, parse_llm_patch_response) in src/remediation/provider/mod.rs"
  - "Structured JSON prompt builder (build_remediation_prompt) including code context slices and schema instructions"
  - "Vendor response envelope extraction (extract_openai_response, extract_anthropic_response, extract_gemini_response, extract_ollama_response) wired into all 4 live LLM providers"
affects: [01-03-PLAN, phase-02, remediation]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Multi-format LLM JSON output normalization (raw array, {\"patches\": [...]} wrapper, and markdown code fences)"
    - "Per-provider JSON envelope extraction separated from HTTP transport for deterministic unit testing"

key-files:
  created: []
  modified:
    - src/remediation/provider/mod.rs
    - src/remediation/provider/openai.rs
    - src/remediation/provider/anthropic.rs
    - src/remediation/provider/gemini.rs
    - src/remediation/provider/ollama.rs

key-decisions:
  - "Centralized strip_markdown_code_fence, parse_patch_candidates_from_text, parse_llm_patch_response, and build_remediation_prompt in src/remediation/provider/mod.rs so all four live LLM providers share identical schema normalization and error handling"
  - "Extracted pure JSON envelope helpers (extract_openai_response, extract_anthropic_response, extract_gemini_response, extract_ollama_response) so each vendor's response structure is unit-tested offline without network calls"

patterns-established:
  - "Fail-closed LLM output parsing: empty or malformed model outputs return descriptive Err(String) rather than silently producing empty patch sets"
  - "Markdown fence tolerance: strip_markdown_code_fence preserves raw JSON objects/arrays while extracting fenced ```json or ``` payloads embedded in surrounding prose"

requirements-completed:
  - REMD-01

coverage:
  - id: D1
    description: "parse_patch_candidates_from_text parses raw JSON arrays [...], object wrappers {\"patches\": [...]}, and markdown-fenced ```json ... ``` blocks into Vec<FilePatchCandidate>"
    requirement: REMD-01
    verification:
      - kind: unit
        ref: "src/remediation/provider/mod.rs#tests::parses_direct_json_array_of_patch_candidates"
        status: pass
      - kind: unit
        ref: "src/remediation/provider/mod.rs#tests::parses_object_wrapper_with_default_patch_explanation"
        status: pass
      - kind: unit
        ref: "src/remediation/provider/mod.rs#tests::parses_markdown_fenced_json_and_plain_fences_with_surrounding_prose"
        status: pass
    human_judgment: false
  - id: D2
    description: "OpenAiProvider, AnthropicProvider, GeminiProvider, and OllamaProvider parse model output text into LlmPatchResponse with populated Vec<FilePatchCandidate>"
    requirement: REMD-01
    verification:
      - kind: unit
        ref: "src/remediation/provider/openai.rs#tests::extracts_raw_and_markdown_fenced_openai_chat_completion_responses"
        status: pass
      - kind: unit
        ref: "src/remediation/provider/anthropic.rs#tests::extracts_anthropic_messages_response"
        status: pass
      - kind: unit
        ref: "src/remediation/provider/gemini.rs#tests::extracts_gemini_generate_content_response"
        status: pass
      - kind: unit
        ref: "src/remediation/provider/ollama.rs#tests::extracts_ollama_generate_response"
        status: pass
    human_judgment: false
  - id: D3
    description: "Malformed or empty LLM output returns a descriptive Err(String) and unparsed_response_error is completely removed"
    requirement: REMD-01
    verification:
      - kind: unit
        ref: "src/remediation/provider/mod.rs#tests::rejects_empty_invalid_and_schema_mismatch_inputs"
        status: pass
    human_judgment: false

# Metrics
duration: 4min
completed: 2026-10-16
status: complete
---

# Phase 1 Plan 02: Structured JSON Patch Response Parsing Summary

**Implemented structured JSON patch candidate parsing (`parse_patch_candidates_from_text` and `parse_llm_patch_response`) in `src/remediation/provider/mod.rs` and wired `OpenAiProvider`, `AnthropicProvider`, `GeminiProvider`, and `OllamaProvider` to parse real model outputs (`REMD-01`).**

## Performance

- **Duration:** 4 min
- **Started:** 2026-10-16T22:21:20Z
- **Completed:** 2026-10-16T22:25:15Z
- **Tasks:** 2
- **Files modified:** 5

## Accomplishments
- Implemented `strip_markdown_code_fence`, `parse_patch_candidates_from_text`, `parse_llm_patch_response`, and `build_remediation_prompt` in `src/remediation/provider/mod.rs` supporting direct JSON arrays (`[...]`), object wrappers (`{"explanation": "...", "patches": [...]}`), and markdown code fences (` ```json ... ``` ` and ` ``` ... ``` `).
- Removed the dead `unparsed_response_error` stub from `src/remediation/provider/`.
- Wired `OpenAiProvider`, `AnthropicProvider`, `GeminiProvider`, and `OllamaProvider` to send structured JSON schema prompts with code slices and parse vendor-specific response envelopes via `extract_openai_response`, `extract_anthropic_response`, `extract_gemini_response`, and `extract_ollama_response`.
- Added unit tests covering direct arrays, object wrappers, markdown code fences, malformed/empty output rejection, secret redaction, and all four provider response envelopes.

## Task Commits

Each task was committed atomically:

1. **Task 1: Implement parse_patch_candidates_from_text and parse_llm_patch_response in provider/mod.rs (REMD-01)** - `ad16f8d` (feat)
2. **Task 2: Wire openai, anthropic, gemini, and ollama providers to structured JSON patch parser (REMD-01)** - `c9a7889` (feat)

## Files Created/Modified
- `src/remediation/provider/mod.rs` - Added `#[derive(PartialEq, Eq)]` and `#[serde(default)]` on `FilePatchCandidate::explanation`, implemented `build_remediation_prompt`, `strip_markdown_code_fence`, `parse_patch_candidates_from_text`, and `parse_llm_patch_response`, removed `unparsed_response_error`, and added unit tests.
- `src/remediation/provider/openai.rs` - Added `extract_openai_response` reading `choices[0].message.content`, updated prompt generation to use `build_remediation_prompt`, and added unit tests.
- `src/remediation/provider/anthropic.rs` - Added `extract_anthropic_response` reading `content[0].text`, updated prompt generation to use `build_remediation_prompt`, and added unit tests.
- `src/remediation/provider/gemini.rs` - Added `extract_gemini_response` reading `candidates[0].content.parts[0].text`, updated prompt generation to use `build_remediation_prompt`, and added unit tests.
- `src/remediation/provider/ollama.rs` - Added `extract_ollama_response` reading `response`, updated prompt generation to use `build_remediation_prompt`, and added unit tests.

## Decisions Made
- Added a shared `build_remediation_prompt` helper in `src/remediation/provider/mod.rs` so all four network providers include `request.context.code_snippets` and request the exact JSON patch schema expected by `parse_llm_patch_response`.
- Preserved raw JSON strings starting with `{...}` or `[...]` in `strip_markdown_code_fence` before scanning for triple-backtick fences so code snippets inside raw JSON string literals containing backticks are never truncated.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Ready for Plan `01-03` (`PIPE-01` unified `ScanPipeline` extraction in `src/engine/pipeline.rs` and removal of `cli <-> remediation` circular dependency).

---
*Phase: 01-critical-architectural-correctness-fixes-p0*
*Completed: 2026-10-16*

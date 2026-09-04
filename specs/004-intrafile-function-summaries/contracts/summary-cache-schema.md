# Contract: Function Summary Cache File

**Feature**: `specs/004-intrafile-function-summaries/spec.md`

The persisted, on-disk shape of the incremental summary cache (FR-010; ADR 0003;
`data-model.md`'s `FunctionSummary`). This is an internal performance artifact, not part of scan
output — no SARIF consumer reads it, and it is safe to delete at any time (forces full
recomputation on the next scan; never produces a wrong answer, only a slower one — see ADR 0003's
soundness note).

## Location

`.flowscope/summary-cache.json`, relative to the scan's working directory by default —
overridable via `FLOWSCOPE_CACHE_DIR`, mirroring `FLOWSCOPE_RULES_DIR`'s existing override
convention (`src/cli/mod.rs`). Not created until the first scan that computes at least one
function summary.

## Shape

```json
{
  "cache_version": 1,
  "summaries": {
    "<cache_key>": {
      "function_name": "validate_and_forward",
      "cwe_id": "CWE-078",
      "param_reaches_sink": { "user_input": true, "config": false },
      "param_reaches_return": { "user_input": false, "config": false },
      "sink_path_template": [
        { "function": "validate_and_forward", "line": 12, "message": "source: parameter 'user_input'" },
        { "function": "validate_and_forward", "line": 14, "message": "sink: os.system(cmd)" }
      ],
      "return_path_template": []
    }
  }
}
```

- `cache_version`: bumped whenever this schema's shape changes in a way that makes old entries
  unreadable; a version mismatch on load is treated as a full cache miss (discard and recompute),
  never a load error.
- Top-level key is `<cache_key>` (research.md #6): a version-stable, non-cryptographic hash of the
  function's own source span plus the `cache_key`s of every same-file function it calls,
  computed bottom-up. One entry per (function, CWE) pair — the same function has one entry per
  in-scope CWE it was summarized for.
- `param_reaches_sink` / `param_reaches_return`: maps a parameter name to the boolean fact
  (`data-model.md`'s `FunctionSummary`).
- `sink_path_template` / `return_path_template`: the ordered path steps (empty array when the
  corresponding fact is `false` for every parameter), each step carrying the function it occurred
  in — this is what makes cross-function `Finding.code_flow` splicing (research.md #5) possible
  without re-walking the callee at every call site.

## Load behavior

- A missing file, a `cache_version` mismatch, or a file that fails to parse as valid JSON in this
  shape are all treated identically: **a full cache miss** — every summary is recomputed from
  scratch for this scan, and the file is fully rewritten at scan end. Never a fatal error, never a
  partial/best-effort parse of a malformed file (constitution Principle III: a scan's findings must
  not depend on guessing at a corrupt cache's intent).
- A `cache_key` present in the file but not needed by the current scan (e.g., the function was
  deleted, or the scan only covers a subset of files) is dropped when the file is rewritten — the
  cache only ever holds entries relevant to the most recently scanned same-file function set it
  covered, keeping it from growing unboundedly across unrelated scans of different subsets of a
  large repository.

## Write behavior

Rewritten in full at the end of a successful scan (not incrementally patched mid-scan), containing
every `FunctionSummary` computed or reused during that scan. Write failures (e.g., a read-only
working directory) are non-fatal — logged as a warning to stderr, exactly like Phase 1's existing
non-fatal file warnings (`src/cli/mod.rs`), never a nonzero exit code on their own, since the
cache is an optimization, not a correctness requirement (ADR 0003).

# Claude Code Review — v0.4.3 (`@{upstream}...HEAD`)

**Date:** 2026-10-17
**Scope:** 94 files, ~6.7k lines of Rust
**Findings:** 15 issues + unused `WorldIndex` fields

## Correctness / Security

1. **Suppression comments count as a fix (`src/remediation/context.rs:195`)**:
   The verifier's re-scan drops suppressed findings. An LLM patch that only adds `# flowscope: ignore` or `# nosec` therefore comes back `VerifiedResolved`.
2. **The new call-graph order can skip findings (`src/engine/summary.rs:211`, confirmed)**:
   Receiver-method and constructor calls aren't edges in the call graph. A caller can be summarized before the methods it uses, and nothing re-runs it. Whether the finding shows up depends on the order the files are sorted in.
3. **The cache serves stale summaries (`src/engine/cache.rs:64`, confirmed)**:
   The cache key ignores cross-file receiver methods, constructors, DTO schemas, CHA implementers (class hierarchy analysis), and the rule set. If you edit `Runner.run` in another file, a warm rescan misses the new finding.
4. **TS/JS dotted module names don't resolve (`src/engine/naming.rs:296`, confirmed)**:
   `with_extension` rewrites `./cmd.util` to `cmd.ts`. Imports of `*.dto.ts` and `*.service.ts` files fail, and those are the NestJS files this feature targets.
5. **MITRE IDs are paired with the wrong names (`src/report/mitre.rs:119`)**:
   `CWE-327` maps to `{T1557, "Brute Force"}` and `CWE-798` maps to `{T1552, "Valid Accounts"}`. PR reports link the wrong ATT&CK pages.
6. **The suppression window is wider for JS/TS/Go (`src/ir/mod.rs:551`, confirmed)**:
   One comment now hides sinks from line `N-1` through `N+2`.
7. **Recursive groups stop early without warning (`src/engine/summary.rs:212`)**:
   They're capped at `max(16, len+1)` rounds. If facts are still changing at the cap, no `CoverageGapFinding` is reported, which breaks the "never a silent skip" rule.
8. **Any parse error drops the whole file (`src/ir/javascript.rs:52`, confirmed)**:
   `has_error()` throws out JS/TS/Go files with any error node, including `// @flow` files. In the editor, every warning disappears as soon as you type an unclosed `(`.
9. **One bad LLM reply ends remediation (`src/remediation/verify.rs:146`)**:
   If the model's reply isn't valid patch JSON, the run stops there. It should retry, as the loop already does for syntax errors and empty patches.
10. **An import alias can pick the wrong class (`src/engine/propagate/receiver.rs:211`)**:
    The bare class name is tried first, so a same-named class in the caller's own directory wins over the imported one.

## Performance (Affects sub-15ms / sub-25ms targets)

11. **The LSP summary map only grows (`src/lsp/handler.rs:105`)**:
    Entries are never removed, and every save clones the whole map.
12. **Repo-wide scans run inside the inner loop (`src/engine/propagate/mod.rs:276`)**:
    They run per typed parameter, per function, per CWE. A bare-name index built once per scan would fix it.
13. **The indexes are built twice per scan (`src/engine/pipeline.rs:153`)**:
    `analyze_source_files` rebuilds the same indexes `compute_summaries_in_memory` just built.

## Maintainability / Hygiene

14. **Rule loading has no single fallback path (`src/rules/loader.rs:464`)**:
    The embedded-rules fallback is scattered across several checks. A typo in a rules path silently loads the embedded packs instead of reporting an error, and which Go/JS models load depends on the directory you run from.
15. **Absolute machine paths (`docs/ARCHITECTURE_REVIEW.md:3`, plus files under `.planning/**`)**:
    These break the relative-path rule in `AGENTS.md`.
16. **Unused `WorldIndex` fields**:
    `call_graph`, `export_map`, `route_index`, and `decorators` on `WorldIndex` are not read.

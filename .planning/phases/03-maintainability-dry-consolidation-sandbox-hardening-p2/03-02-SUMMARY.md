---
phase: 03-maintainability-dry-consolidation-sandbox-hardening-p2
plan: 02
subsystem: remediation-and-git-sandbox
tags: [sandbox-hardening, tempfile, path-traversal, git-option-injection]

# Dependency graph
requires:
  - phase: 01-03
    provides: "Unified ScanPipeline used by remediation::context::scan_paths"
  - phase: 03-01
    provides: "Unified CST comment suppressions and MITRE taxonomy mapper"
provides:
  - "sanitize_sandbox_relative_path and relative-path-preserving write_sandbox in src/remediation/verify.rs"
  - "tempfile::TempDir-backed clone_remote_repo, sanitize_git_subpath, git_diff_file, and git_show_file_to_temp with '--' separators in src/git/mod.rs"
affects: [phase-03, remediation, git]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Component::Normal path sanitization with Component::ParentDir ('..') rejection before joining onto tempfile::TempDir roots"
    - "tempfile::TempDir RAII sandbox management and '--' argument separators across git subprocess invocations"

key-files:
  created: []
  modified:
    - src/remediation/verify.rs
    - src/git/mod.rs

key-decisions:
  - "Preserved sanitized relative paths under tempfile::TempDir in write_sandbox by stripping repo_root (when present), rejecting Component::ParentDir ('..'), and collecting Component::Normal segments so multi-file patches with identical basenames (e.g., src/a/handler.py and src/b/handler.py) never collide or escape the sandbox"
  - "Replaced manual PID/timestamp/counter temp directory creation in src/git/mod.rs with tempfile::Builder::new().prefix('flowscope_git_').tempdir(), added sanitize_git_subpath, and passed '--' option-injection separators across git clone, git checkout, git diff, and git show commands"

patterns-established:
  - "Sandbox path writes always validate against Component::ParentDir ('..') and recreate parent directories inside tempfile::TempDir"
  - "Git subprocess calls validate ref/URL arguments against leading '-' and pass '--' before positional arguments"

requirements-completed:
  - SNDX-01

coverage:
  - id: D1
    description: "Preserve sanitized relative directory structure in src/remediation/verify.rs::write_sandbox and reject parent-directory traversal"
    requirement: SNDX-01
    verification:
      - kind: unit
        ref: "src/remediation/verify.rs#tests::test_write_sandbox_preserves_relative_paths_for_same_basename_files"
        status: pass
      - kind: unit
        ref: "src/remediation/verify.rs#tests::test_write_sandbox_rejects_parent_dir_traversal"
        status: pass
      - kind: integration
        ref: "tests/integration/us2_ai_remediation_reverification.rs#test_remediation_reverification_pass"
        status: pass
      - kind: integration
        ref: "tests/integration/us5_ai_remediation_verification_correctness.rs"
        status: pass
    human_judgment: false
  - id: D2
    description: "Refactor src/git/mod.rs to use tempfile::TempDir and '--' git argument separators"
    requirement: SNDX-01
    verification:
      - kind: unit
        ref: "src/git/mod.rs#tests::test_clone_remote_repo_rejects_option_injection_and_subpath_traversal"
        status: pass
      - kind: unit
        ref: "src/git/mod.rs#tests::test_git_diff_and_show_to_temp_with_dash_prefixed_or_nested_paths"
        status: pass
    human_judgment: false

# Metrics
duration: 5min
completed: 2026-10-16
status: complete
---

# Phase 3 Plan 02: Remediation & Git Sandbox Hardening Summary

**Hardened `src/remediation/verify.rs::write_sandbox` to preserve sanitized relative directory paths and reject `..` traversal, and refactored `src/git/mod.rs` to use `tempfile::TempDir` RAII sandboxes and `"--"` argument separators across `git` subprocess invocations (`SNDX-01`).**

## Performance

- **Duration:** 5 min
- **Started:** 2026-10-17T01:25:45Z
- **Completed:** 2026-10-17T01:30:15Z
- **Tasks:** 2
- **Files modified:** 2

## Accomplishments
- Implemented [`sanitize_sandbox_relative_path`](src/remediation/verify.rs) and updated [`write_sandbox`](src/remediation/verify.rs) to preserve sanitized relative directory trees inside the verification `TempDir` while rejecting `Component::ParentDir` (`..`), allowing multi-file patches touching files with identical basenames (e.g., `src/a/handler.py` and `src/b/handler.py`) to coexist without collision (`SNDX-01`).
- Replaced manual `SANDBOX_COUNTER` / PID / timestamp temporary directory creation in [`src/git/mod.rs`](src/git/mod.rs) with `tempfile::Builder::new().prefix("flowscope_git_").tempdir()`.
- Added [`sanitize_git_subpath`](src/git/mod.rs), [`git_diff_file`](src/git/mod.rs), and [`git_show_file_to_temp`](src/git/mod.rs) with leading-dash validation and `"--"` argument separators across `git clone`, `git checkout`, `git diff`, and `git show`.

## Task Commits

Each task was committed atomically:

1. **Task 1: Preserve sanitized relative paths in src/remediation/verify.rs::write_sandbox and reject parent-directory traversal (SNDX-01)** - `5ae0e2e` (fix)
2. **Task 2: Refactor src/git/mod.rs to use tempfile::TempDir and "--" git argument separators (SNDX-01)** - `a0b4929` (fix)

## Files Created/Modified
- `src/remediation/verify.rs` - Added `sanitize_sandbox_relative_path`, updated `write_sandbox` to create parent directories and preserve relative paths, and added unit tests for identical basenames and `..` traversal rejection.
- `src/git/mod.rs` - Replaced manual temp dir counter with `tempfile::TempDir`, added `sanitize_git_subpath`, `git_diff_file`, and `git_show_file_to_temp` with `"--"` separators, and added unit tests.

## Decisions Made
- Stripped `repo_root` when present in `sanitize_sandbox_relative_path` before collecting `Component::Normal` segments so absolute `target_file` paths under `repo_root` map cleanly to their repo-relative paths inside the `TempDir` sandbox while single-file scans where `target_file == repo_root` fall back to `file_name()`.
- Kept `temp_dir_guard` as a `tempfile::TempDir` during `clone_remote_repo` and only invoked `.keep()` once clone and subpath validation succeeded, guaranteeing automatic RAII cleanup on all early error paths while preserving `ClonedRepoSandbox`'s public struct fields and `Drop` implementation.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Phase 3 (`03-maintainability-dry-consolidation-sandbox-hardening-p2`) is complete (`03-01` and `03-02` both complete).
- Ready for Phase 4 (`04-packaging-cross-file-type-typescript-dto-extensibility-p3`).

---
*Phase: 03-maintainability-dry-consolidation-sandbox-hardening-p2*
*Completed: 2026-10-16*

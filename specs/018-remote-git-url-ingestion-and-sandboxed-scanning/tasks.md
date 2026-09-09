# Tasks: specs/018-remote-git-url-ingestion-and-sandboxed-scanning

## Phase 1: Git Ingestion & Sandboxing Core
- [x] T001: Implement `src/git/mod.rs` with `is_git_url`, `ClonedRepoSandbox`, and `clone_remote_repo`
- [x] T002: Add unit tests for Git URL detection and sandbox cleanup in `src/git/mod.rs`

## Phase 2: SARIF Version Control Provenance & Reporting
- [x] T003: Add `VersionControlDetails` and `versionControlProvenance` in `src/sarif/model.rs` and `src/sarif/serialize.rs`
- [x] T004: Update `src/report/html.rs` and `src/report/mod.rs` to display repository URL, ref, and commit metadata

## Phase 3: CLI Argument Parsing & Wiring
- [x] T005: Update `Command::Scan` in `src/cli/args.rs` with `--ref` and `--subpath`
- [x] T006: Update `run_scan` in `src/cli/mod.rs` to transparently clone remote URLs, scan sandboxes, normalize relative paths, and clean up

## Phase 4: Integration Testing & Verification
- [x] T007: Author comprehensive integration tests in `tests/integration/us_remote_git_scan.rs`
- [x] T008: Update `docs/CLI_REFERENCE.md`, `docs/BACKLOG.md`, and `README.md`
- [x] T009: Run full verification suite (`cargo test`, `cargo clippy`, `cargo fmt`)


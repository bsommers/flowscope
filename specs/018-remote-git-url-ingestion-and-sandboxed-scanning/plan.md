# Implementation Plan: 018-remote-git-url-ingestion-and-sandboxed-scanning

**Goal**: Implement remote Git URL ingestion, shallow sandboxed cloning, branch/tag resolution, SARIF `versionControlProvenance`, and RAII cleanup in Flowscope.

---

## Architecture Plan

1. **`src/git/mod.rs`**:
   - `is_git_url(path: &Path) -> bool`
   - `struct ClonedRepoSandbox`:
     - Fields: `temp_dir: PathBuf`, `repository_url: String`, `target_path: PathBuf`, `commit_sha: Option<String>`, `git_ref: Option<String>`
     - `impl Drop for ClonedRepoSandbox`: cleans up temp directory
   - `clone_remote_repo(url: &str, git_ref: Option<&str>, subpath: Option<&Path>) -> Result<ClonedRepoSandbox, String>`:
     - Runs `git clone --depth 1 ...`
     - Queries `git rev-parse HEAD`

2. **CLI Integration (`src/cli/args.rs` & `src/cli/mod.rs`)**:
   - Add `--ref` (alias `--branch`) and `--subpath` to `Command::Scan`.
   - Update `run_scan`: if any requested path is a Git URL, clone to sandbox before scanning, set package roots to sandbox root/subpath, pass `versionControlProvenance` metadata to SARIF and HTML renderers.

3. **SARIF & Reporting Metadata (`src/sarif/` & `src/report/html.rs`)**:
   - Add `VersionControlDetails` struct to `src/sarif/model.rs`.
   - Update `src/sarif/serialize.rs` to populate `versionControlProvenance` when git metadata is present.
   - Update `src/report/html.rs` header to show git repository URL and commit SHA when scanning remote targets.

4. **Integration Testing (`tests/integration/us_remote_git_scan.rs`)**:
   - Test scanning local fixture git repositories as `file://` or local git URLs.
   - Test sandboxed clone and cleanup.
   - Test SARIF `versionControlProvenance` emission.
   - Test `--ref` and `--subpath` targeting.

5. **Documentation & Roadmap**:
   - Update `docs/CLI_REFERENCE.md`, `docs/BACKLOG.md`, and `README.md`.

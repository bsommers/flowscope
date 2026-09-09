# Spec 018: Remote Git URL Ingestion & Ephemeral Sandboxed Scanning

**Version**: 1.0.0  
**Status**: Approved  
**Author**: Flowscope Core Architecture Team  
**Date**: 2026-09-09  

---

## 1. Objectives & User Stories

### User Story 1: Zero-Install Remote Repository Scanning (FR-018-01)
As a security auditor, developer, or CI engineer, I want to scan a remote Git repository directly by passing its URL (e.g. `flowscope scan https://github.com/org/repo`) so that I do not need to manually clone, configure, or manage local repository working trees before running a scan.

### User Story 2: Branch, Tag, and Subpath Targeting (FR-018-02)
As a security engineer triaging a specific release or PR, I want to pass `--ref <BRANCH|TAG|COMMIT>` and optional `--subpath <DIR>` so that Flowscope analyzes the exact version and sub-service folder of interest.

### User Story 3: Sandboxed Lifecycle with Guaranteed Cleanup (FR-018-03)
As a systems administrator running Flowscope on shared CI runners, I want ephemeral sandbox directories that automatically wipe clean via RAII drop guards upon process completion, error, or early termination, leaving zero residual disk artifacts.

### User Story 4: SARIF Version Control Provenance & Dashboard Attribution (FR-018-04)
As a DevSecOps engineer consuming scan outputs, I want SARIF reports to populate standard `versionControlProvenance` (repository URI, revision ID / commit SHA, branch) and HTML dashboards to display the target Git URL and commit metadata with clean relative source paths.

---

## 2. Functional Requirements

- **FR-018-01 (Git URL Recognition)**: Recognize HTTPS (`https://...`), SSH (`git@...`, `ssh://...`), and Git (`git://...`) remote repository URLs in place of filesystem paths in `flowscope scan` and `flowscope coverage`.
- **FR-018-02 (Fast Shallow Cloning)**: Default to shallow cloning (`--depth 1`) for blazing-fast network download times. If a specific branch or tag is requested via `--ref`, clone with `--branch <REF> --depth 1`.
- **FR-018-03 (Revision & Metadata Capture)**: Extract the resolved commit SHA (`git rev-parse HEAD`) from the cloned repository.
- **FR-018-04 (RAII Sandbox Teardown)**: Encapsulate the clone directory in a `ClonedRepoSandbox` struct implementing `Drop` to guarantee immediate filesystem cleanup.
- **FR-018-05 (SARIF & Report Path Relative Normalization)**: Strip sandbox temporary directories so all finding locations and code flow steps are relative to the repository root.
- **FR-018-06 (SARIF `versionControlProvenance`)**: Emit standard SARIF `versionControlProvenance` containing `repositoryUri`, `revisionId`, and `branch`.

---

## 3. Success Criteria & Verification

1. `flowscope scan https://github.com/owner/repo --format sarif` clones into a temporary sandbox, scans, cleans up, and outputs valid SARIF with `versionControlProvenance`.
2. `flowscope scan https://github.com/owner/repo --ref main --format html --output report.html` produces a dashboard with git metadata in header.
3. Cloned temp directory is completely removed after command execution.
4. Clean `cargo clippy --all-targets -- -D warnings`, clean `cargo fmt`, and 100% pass rate on integration tests.

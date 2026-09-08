# Feature Specification: Developer Tooling & Git / CI Integration (Phase 9)

**Feature Branch**: `015-developer-tooling-and-git-integration`  
**Created**: 2026-09-08  
**Status**: Planned  
**Input**: Phase 9 strategic roadmap directive for Developer Tooling, Pre-Commit hooks, `flowscope init`, GitHub Action CI SARIF upload, and `flowscope fix` auto-remediation.

---

## 1. Scope & Motivation

Developers and security engineers need seamless integrations to adopt Flowscope across developer workstations and CI/CD pipelines without friction.

Phase 9 introduces four developer-focused capabilities:
1. **Native Pre-Commit Hook (`.pre-commit-hooks.yaml`)**: Zero-overhead git pre-commit hook that scans modified files before commit and fails when vulnerabilities are detected.
2. **`--fail-on-findings` CLI Flag**: Allows `flowscope scan` to exit with code 1 if findings exist, enabling strict CI gates.
3. **Project Scaffolding CLI (`flowscope init`)**: One-command scaffolding of `.flowscope/`, `.flowscope/config.yaml`, and sample `.flowscope/models/example.yaml`.
4. **GitHub Action Integration (`action.yml` & `.github/workflows/flowscope-scan.yml`)**: Action definition supporting SARIF generation and direct integration with GitHub Code Scanning alerts.
5. **Interactive Remediation & Auto-Patch CLI (`flowscope fix`)**: Analyzes SARIF findings and proposes or automatically applies code patches (e.g. `shlex.quote`, `html.escape`, parameterization, or security guard decorators).

---

## 2. User Scenarios & Acceptance Criteria

### User Story 1 - Git Pre-Commit Hook & Strict CI Gate (Priority: P1)
A developer stages Python files and runs `git commit` or `pre-commit run`.

**Acceptance Scenarios**:
1. **Given** a repository with `.pre-commit-hooks.yaml`, **When** `pre-commit` runs `flowscope scan --fail-on-findings <files>`, **Then** if no vulnerabilities exist, it exits 0; if vulnerabilities exist, it prints findings and exits 1.
2. **Given** `flowscope scan` with `--fail-on-findings`, **When** findings are discovered, **Then** it exits with code 1.

---

### User Story 2 - Project Scaffolding with `flowscope init` (Priority: P1)
A team adopts Flowscope on a new Python repo. They run `flowscope init`.

**Acceptance Scenarios**:
1. **Given** an uninitialized directory, **When** `flowscope init` runs, **Then** it creates `.flowscope/`, `.flowscope/config.yaml`, and `.flowscope/models/example.yaml` with documented template configs and exits 0.
2. **Given** an already initialized directory, **When** `flowscope init` runs without `--force`, **Then** it informs the user without overwriting existing configs.

---

### User Story 3 - Interactive & Automated Remediation with `flowscope fix` (Priority: P1)
A developer encounters a command injection (`CWE-078`) or XSS (`CWE-079`) finding and runs `flowscope fix`.

**Acceptance Scenarios**:
1. **Given** a scan with a command injection finding on `os.system(cmd)`, **When** `flowscope fix <path>` runs in dry-run mode, **Then** it displays a unified diff showing `import shlex` and `shlex.quote(cmd)`.
2. **Given** `flowscope fix <path> --apply`, **When** the command runs, **Then** the file is safely patched on disk and verified.

---

## 3. Functional Requirements

- **FR-001**: Root repository MUST contain `.pre-commit-hooks.yaml` defining the `flowscope` hook.
- **FR-002**: `flowscope scan` MUST support `--fail-on-findings` (or `--strict`) returning exit code 1 when findings exist.
- **FR-003**: CLI MUST implement `flowscope init [path] [--force]`.
- **FR-004**: CLI MUST implement `flowscope fix [paths]... [--sarif <file>] [--apply]`.
- **FR-005**: Root repository MUST contain `action.yml` and `.github/workflows/flowscope-scan.yml` for GitHub Action and Code Scanning integration.

---

## 4. Success Criteria

- **SC-001**: `flowscope init` generates valid config and model templates.
- **SC-002**: `flowscope fix` generates valid, syntactically correct Python patches for in-scope CWEs.
- **SC-003**: Sub-second execution for all CLI tools.
- **SC-004**: Zero clippy warnings with `-D warnings` and 100% test pass rate.

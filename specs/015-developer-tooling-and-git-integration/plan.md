# Implementation Plan: Developer Tooling & Git / CI Integration (Phase 9)

## 1. Objectives

1. Add `--fail-on-findings` (alias `--strict`) flag to `flowscope scan` in `src/cli/args.rs` and `src/cli/mod.rs`.
2. Add `.pre-commit-hooks.yaml` in the root repository.
3. Implement `flowscope init` CLI subcommand in `src/cli/init.rs` to generate `.flowscope/`, `.flowscope/config.yaml`, and sample `.flowscope/models/custom_orm.yaml`.
4. Create root `action.yml` and `.github/workflows/flowscope-scan.yml` for GitHub Actions and GitHub Code Scanning Alerts integration.
5. Implement `flowscope fix` CLI subcommand in `src/cli/fix.rs` to propose and apply remediation patches for in-scope CWEs.
6. Write integration tests and verify full suite.

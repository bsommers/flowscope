# Implementation Tasks: Developer Tooling & Git / CI Integration (Phase 9)

- [x] Task 1: Add `--fail-on-findings` (`--strict`) flag to `flowscope scan` in `src/cli/args.rs` and `src/cli/mod.rs`.
- [x] Task 2: Create root `.pre-commit-hooks.yaml` for pre-commit integration.
- [x] Task 3: Implement `flowscope init` CLI command in `src/cli/init.rs` to scaffold project configurations and model templates.
- [x] Task 4: Create root `action.yml` and `.github/workflows/flowscope-scan.yml` for GitHub Action and Code Scanning SARIF upload.
- [x] Task 5: Implement `flowscope fix` CLI command in `src/cli/fix.rs` to propose dry-run unified diffs and apply auto-remediations.
- [x] Task 6: Wire `init` and `fix` subcommands into `src/cli/args.rs` and `src/cli/mod.rs`.
- [x] Task 7: Write integration test suites for `flowscope init`, `--fail-on-findings`, and `flowscope fix`.
- [x] Task 8: Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `./scripts/run_benchmark.sh`.


# Implementation Tasks: Declarative Framework Contract Schema & Dynamic Model Packs (Phase 8)

- [x] Task 1: Extend `src/rules/model.rs` and create `src/rules/schema.rs` with `FrameworkModel`, `TaskQueueModel`, and schema validation logic.
- [x] Task 2: Update `src/rules/loader.rs` to support loading `FrameworkModel` packs, auto-discovering `.flowscope/models/*.yaml`, and merging dynamic rules and task queue specs into `RuleSet`.
- [x] Task 3: Update `src/engine/tasks.rs` and `src/engine/propagate.rs` to support dynamic task queue dispatch methods from loaded models.
- [x] Task 4: Implement CLI subcommands `flowscope model validate <path>...` and `flowscope model list` in `src/cli/model.rs` and wire into `src/cli/args.rs` and `src/cli/mod.rs`.
- [x] Task 5: Support `--models-dir` and `--model` on `flowscope scan`.
- [x] Task 6: Write unit tests for schema validation, CLI model validation, and model listing.
- [x] Task 7: Write integration test verifying dynamic local model packs in `.flowscope/models/*.yaml` detect vulnerabilities end-to-end without Rust engine changes.
- [x] Task 8: Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `./scripts/run_benchmark.sh`.


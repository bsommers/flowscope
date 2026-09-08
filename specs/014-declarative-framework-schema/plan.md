# Implementation Plan: Declarative Framework Contract Schema & Dynamic Model Packs (Phase 8)

## 1. Objectives

1. Define `FrameworkModel`, `TaskQueueModel`, and validation logic in `src/rules/model.rs` and `src/rules/schema.rs`.
2. Implement model discovery and merging in `src/rules/loader.rs`:
   - Auto-discover `.flowscope/models/*.yaml` in CWD and scanned package roots.
   - Load models from `--models-dir` or `--model` CLI arguments.
   - Merge dynamic rules, invariants, and task queue dispatchers into the active engine.
3. Implement CLI subcommands in `src/cli/args.rs` and `src/cli/model.rs`:
   - `flowscope model validate <path>...`
   - `flowscope model list [--models-dir <path>] [--model <path>]`
   - Update `flowscope scan` with `--models-dir` and `--model` options.
4. Integrate dynamic task queue methods with `src/engine/tasks.rs`.
5. Add unit and integration tests covering schema validation, CLI commands, and dynamic end-to-end scanning.

## 2. Technical Architecture

- **`src/rules/schema.rs`**: Core validation function `validate_model_file(path)` and `validate_model(model)`.
- **`src/rules/loader.rs`**: Extended with `discover_models(roots, extra_dirs, extra_files)`.
- **`src/cli/model.rs`**: Execution logic for `flowscope model validate` and `flowscope model list`.
- **`src/cli/args.rs`**: CLI arg parser updates for `Model` subcommand and `Scan` arguments.

//! Phase 9 (specs/015-developer-tooling-and-git-integration), User Story 2:
//! Repository initialization scaffolding (`flowscope init [path] [--force]`).

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_flowscope_init_creates_config_and_sample_models() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_init_scaffold_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let outcome = run_raw(&["init", temp_dir.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 0,
        "init should exit 0, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome
            .stdout
            .contains("Successfully initialized Flowscope"),
        "stdout should confirm init success: {}",
        outcome.stdout
    );

    let config_file = temp_dir.join(".flowscope.yaml");
    let model_file = temp_dir.join(".flowscope/models/example_custom_orm.yaml");

    assert!(config_file.exists(), ".flowscope.yaml should exist");
    assert!(model_file.exists(), "example_custom_orm.yaml should exist");

    // The generated example model should be valid according to the schema
    let validate_outcome = run_raw(&["model", "validate", model_file.to_str().unwrap()]);
    assert_eq!(
        validate_outcome.exit_code, 0,
        "scaffolded example model should pass validation: {}",
        validate_outcome.stdout
    );

    // Re-running init without --force produces notice and doesn't fail
    let rerun_outcome = run_raw(&["init", temp_dir.to_str().unwrap()]);
    assert_eq!(
        rerun_outcome.exit_code, 0,
        "rerun init should exit 0: {}",
        rerun_outcome.stdout
    );
    assert!(
        rerun_outcome.stdout.contains("already initialized"),
        "rerun init should output notice: {}",
        rerun_outcome.stdout
    );

    // Re-running with --force succeeds
    let force_outcome = run_raw(&["init", "--force", temp_dir.to_str().unwrap()]);
    assert_eq!(
        force_outcome.exit_code, 0,
        "force init should exit 0: {}",
        force_outcome.stdout
    );
    assert!(
        force_outcome
            .stdout
            .contains("Successfully initialized Flowscope"),
        "force init should re-initialize: {}",
        force_outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

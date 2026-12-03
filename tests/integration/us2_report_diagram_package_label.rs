//! User Story 2: a Phase 4 cross-package finding's diagrams show the package label per step (Acceptance Scenario 3).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn report_diagrams_show_package_labels_for_multi_root_scan() {
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossmodule/chain/packages/app/src",
        "tests/fixtures/crossmodule/chain/packages/forward/src",
        "tests/fixtures/crossmodule/chain/packages/sink/src",
        "--format",
        "markdown",
    ]);
    assert_eq!(outcome.exit_code, 0);

    // Verify package labels appear in the output
    assert!(
        outcome
            .stdout
            .contains("package 'tests/fixtures/crossmodule/chain/packages/app/src'"),
        "ASCII or Mermaid should contain app package label"
    );
    assert!(
        outcome
            .stdout
            .contains("package 'tests/fixtures/crossmodule/chain/packages/sink/src'"),
        "ASCII or Mermaid should contain sink package label"
    );

    // Specifically check inside the Mermaid block as well
    let mermaid_start = outcome.stdout.find("```mermaid").expect("mermaid block");
    let mermaid_slice = &outcome.stdout[mermaid_start..];
    assert!(mermaid_slice.contains("package '"));
}

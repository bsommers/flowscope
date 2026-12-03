//! User Story 2: a Phase 1 single-function (minimum two-step) finding renders both diagram forms correctly (Acceptance Scenario 4).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn report_diagrams_render_minimal_two_step_finding() {
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/utils.py",
        "--format",
        "markdown",
    ]);
    assert_eq!(outcome.exit_code, 0);

    // ASCII check: 2 boxes, exactly 1 connector
    assert!(outcome.stdout.contains("```text\n"));
    let text_start = outcome.stdout.find("```text\n").unwrap();
    let text_end = outcome.stdout[text_start..].find("```\n\n").unwrap() + text_start;
    let ascii_block = &outcome.stdout[text_start..text_end];
    let v_count = ascii_block.matches("v\n").count();
    assert_eq!(v_count, 1, "two-step diagram must have exactly 1 connector");

    // Mermaid check: n0, n1, and n0 --> n1
    assert!(outcome.stdout.contains("```mermaid\nflowchart TD\n"));
    let mermaid_start = outcome.stdout.find("```mermaid").unwrap();
    let mermaid_slice = &outcome.stdout[mermaid_start..];
    assert!(mermaid_slice.contains("n0["));
    assert!(mermaid_slice.contains("n1["));
    assert!(mermaid_slice.contains("n0 --> n1"));
    assert!(!mermaid_slice.contains("n2["));
}

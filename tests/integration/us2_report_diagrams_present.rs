//! User Story 2: a multi-step finding's report includes both an ASCII diagram
//! and a Mermaid flowchart block, both readable/parseable (Acceptance Scenarios 1-2).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn report_includes_both_ascii_and_mermaid_diagrams() {
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "markdown",
    ]);
    assert_eq!(outcome.exit_code, 0);

    // ASCII diagram assertions
    assert!(outcome.stdout.contains("```text\n"));
    assert!(outcome.stdout.contains("+--"));
    assert!(outcome.stdout.contains("|\n"));
    assert!(outcome.stdout.contains("v\n"));

    // Mermaid diagram assertions
    assert!(outcome.stdout.contains("```mermaid\nflowchart TD\n"));
    assert!(outcome.stdout.contains("n0 --> n1"));

    // Verify ordering in Mermaid matches the steps
    let mermaid_start = outcome
        .stdout
        .find("```mermaid")
        .expect("mermaid block present");
    let mermaid_end = outcome.stdout[mermaid_start..]
        .find("```\n")
        .expect("mermaid end")
        + mermaid_start;
    let mermaid_block = &outcome.stdout[mermaid_start..mermaid_end];

    assert!(mermaid_block.contains("n0["));
    assert!(mermaid_block.contains("n1["));
    assert!(mermaid_block.contains("n2["));
    assert!(mermaid_block.contains("n3["));
    assert!(mermaid_block.contains("n0 --> n1 --> n2 --> n3"));
}

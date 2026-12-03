//! User Story 3: flowscope diagram --input <sarif> --finding 0 --format mermaid (and --format ascii)
//! matches byte-for-byte the same finding's diagram as embedded in the full Markdown report (Acceptance Scenario 1, SC-005).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn standalone_diagram_matches_embedded_report_diagram() {
    let temp_sarif = std::env::temp_dir().join("us3_test_sarif.json");
    let _ = std::fs::remove_file(&temp_sarif);

    // Generate SARIF output
    let scan_sarif = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "sarif",
        "--output",
        temp_sarif.to_str().unwrap(),
    ]);
    assert_eq!(scan_sarif.exit_code, 0);

    // Generate full Markdown report
    let scan_md = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "markdown",
    ]);
    assert_eq!(scan_md.exit_code, 0);

    // Extract finding 0's ASCII block from Markdown report
    let text_start = scan_md.stdout.find("```text\n").expect("```text start");
    let ascii_content_start = text_start + "```text\n".len();
    let ascii_content_end = scan_md.stdout[ascii_content_start..]
        .find("```\n")
        .expect("``` end")
        + ascii_content_start;
    let embedded_ascii = &scan_md.stdout[ascii_content_start..ascii_content_end];

    // Extract finding 0's Mermaid block from Markdown report
    let mermaid_start = scan_md
        .stdout
        .find("```mermaid\n")
        .expect("```mermaid start");
    let mermaid_end = scan_md.stdout[mermaid_start..]
        .find("```\n")
        .expect("``` end")
        + mermaid_start
        + "```\n".len();
    let embedded_mermaid = &scan_md.stdout[mermaid_start..mermaid_end];

    // Generate standalone ASCII diagram
    let standalone_ascii = run_raw(&[
        "diagram",
        "--input",
        temp_sarif.to_str().unwrap(),
        "--finding",
        "0",
        "--format",
        "ascii",
    ]);
    assert_eq!(standalone_ascii.exit_code, 0);
    assert_eq!(
        standalone_ascii.stdout, embedded_ascii,
        "standalone ASCII diagram must match report byte-for-byte"
    );

    // Generate standalone Mermaid diagram
    let standalone_mermaid = run_raw(&[
        "diagram",
        "--input",
        temp_sarif.to_str().unwrap(),
        "--finding",
        "0",
        "--format",
        "mermaid",
    ]);
    assert_eq!(standalone_mermaid.exit_code, 0);
    assert_eq!(
        standalone_mermaid.stdout, embedded_mermaid,
        "standalone Mermaid diagram must match report byte-for-byte"
    );

    let _ = std::fs::remove_file(&temp_sarif);
}

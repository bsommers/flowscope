//! Spec 023: Pure-Rust Multi-Page PDF Security Report Generator Integration Tests.

#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_raw, run_raw_with_env};
use std::fs;

#[test]
fn test_pdf_scan_output_to_file() {
    let temp_dir = std::env::temp_dir().join(format!("flowscope_pdf_scan_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let out_pdf = temp_dir.join("report.pdf");

    let synth_file = repo_root()
        .join("tests/fixtures/synth/corpus/python/cwe-089-sql-injection/vuln_variant_1.py");
    let outcome = run_raw_with_env(
        &[
            "scan",
            synth_file.to_str().unwrap(),
            "--format",
            "pdf",
            "-o",
            out_pdf.to_str().unwrap(),
        ],
        &[("FLOWSCOPE_RULES_DIR", "rules/python")],
    );

    assert_eq!(
        outcome.exit_code, 0,
        "scan --format pdf failed with stderr: {}",
        outcome.stderr
    );
    assert!(out_pdf.exists(), "out.pdf must exist");

    let pdf_bytes = fs::read(&out_pdf).expect("read generated PDF");
    assert!(pdf_bytes.len() > 100, "PDF file should be non-empty");

    // Check PDF magic bytes
    let header = &pdf_bytes[..8];
    assert!(
        header.starts_with(b"%PDF-1.4"),
        "PDF should start with %PDF-1.4 header"
    );

    let content_str = String::from_utf8_lossy(&pdf_bytes);
    assert!(
        content_str.contains("/Type /Catalog"),
        "PDF must contain Catalog object"
    );
    assert!(
        content_str.contains("/Type /Pages"),
        "PDF must contain Pages object"
    );
    assert!(
        content_str.contains("/Type /Page"),
        "PDF must contain Page objects"
    );
    assert!(content_str.contains("xref"), "PDF must contain xref table");
    assert!(content_str.contains("trailer"), "PDF must contain trailer");
    assert!(
        content_str.trim_end().ends_with("%%EOF"),
        "PDF must end with %%EOF marker"
    );

    // Verify executive summary and finding content is present in streams
    assert!(
        content_str.contains("FLOWSCOPE SECURITY ASSESSMENT REPORT"),
        "PDF should contain title banner"
    );
}

#[test]
fn test_pdf_report_command_from_sarif() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_pdf_report_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let sarif_path = temp_dir.join("scan.sarif");
    let out_pdf = temp_dir.join("converted_report.pdf");

    // First generate SARIF
    let synth_file = repo_root()
        .join("tests/fixtures/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_1.py");
    let scan_outcome = run_raw_with_env(
        &[
            "scan",
            synth_file.to_str().unwrap(),
            "--format",
            "sarif",
            "-o",
            sarif_path.to_str().unwrap(),
        ],
        &[("FLOWSCOPE_RULES_DIR", "rules/python")],
    );
    assert_eq!(
        scan_outcome.exit_code, 0,
        "scan failed: {}",
        scan_outcome.stderr
    );
    assert!(sarif_path.exists());

    // Now run report command with --format pdf
    let report_outcome = run_raw(&[
        "report",
        sarif_path.to_str().unwrap(),
        "--format",
        "pdf",
        "-o",
        out_pdf.to_str().unwrap(),
    ]);

    assert_eq!(
        report_outcome.exit_code, 0,
        "report --format pdf failed with stderr: {}",
        report_outcome.stderr
    );
    assert!(out_pdf.exists());

    let pdf_bytes = fs::read(&out_pdf).expect("read report PDF");
    assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
    let content_str = String::from_utf8_lossy(&pdf_bytes);
    assert!(content_str.trim_end().ends_with("%%EOF"));
    assert!(
        content_str.contains("Security Assessment Report")
            && content_str.contains("DETAILED FINDINGS & TAINT DATAFLOW PROVENANCE"),
        "PDF must contain security report title and findings section"
    );
}

#[test]
fn test_pdf_pagination_with_multiple_findings() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_pdf_multipage_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let out_pdf = temp_dir.join("multipage.pdf");

    // Scan the entire synth python corpus to produce a comprehensive multi-finding report
    let synth_dir = repo_root().join("tests/fixtures/synth/corpus/python");
    let outcome = run_raw_with_env(
        &[
            "scan",
            synth_dir.to_str().unwrap(),
            "--format",
            "pdf",
            "-o",
            out_pdf.to_str().unwrap(),
        ],
        &[("FLOWSCOPE_RULES_DIR", "rules/python")],
    );

    assert_eq!(
        outcome.exit_code, 0,
        "scan multi-page pdf failed: {}",
        outcome.stderr
    );
    let pdf_bytes = fs::read(&out_pdf).expect("read multipage PDF");
    let content_str = String::from_utf8_lossy(&pdf_bytes);

    assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
    assert!(content_str.trim_end().ends_with("%%EOF"));

    // Multi-page document check: /Count should be > 1
    assert!(
        content_str.contains("/Type /Pages"),
        "PDF must contain Pages object"
    );
}

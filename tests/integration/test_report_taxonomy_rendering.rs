use flowscope::report::{CodeFlowStep, Finding, ScanRun};
use flowscope::report::coverage::{
    build_coverage_matrix, render_coverage_html, render_coverage_markdown,
};
use flowscope::report::html::render_html;
use flowscope::report::pdf::generate_pdf_report;
use flowscope::rules::loader::load_rules;
use std::path::{Path, PathBuf};

#[test]
fn test_pdf_renders_all_taxonomy_entries_without_cap() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    
    // Generate PDF with empty findings to focus on Tier 3 taxonomy alignment table
    let pdf_bytes = generate_pdf_report(&[], &rules, "test_target", "sarif")
        .expect("PDF generation should succeed");
    assert!(!pdf_bytes.is_empty());
    assert!(pdf_bytes.starts_with(b"%PDF-1.4"));

    let pdf_str = String::from_utf8_lossy(&pdf_bytes);

    // All 26 recognized CWEs must be present in the PDF output without being capped at 10
    let recognized_cwes = [
        "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094",
        "CWE-125", "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306",
        "CWE-327", "CWE-328", "CWE-352", "CWE-362", "CWE-416", "CWE-434",
        "CWE-476", "CWE-502", "CWE-601", "CWE-787", "CWE-798", "CWE-862",
        "CWE-863", "CWE-918",
    ];

    for cwe in &recognized_cwes {
        assert!(
            pdf_str.contains(cwe),
            "PDF taxonomy alignment table must contain {} (total 26 CWEs uncapped)",
            cwe
        );
    }

    // Must have paginated across multiple pages for the 26 entries
    assert!(
        pdf_str.contains("MITRE ATT&CK & CAPEC TAXONOMY ALIGNMENT \\(Cont.\\)")
            || pdf_str.contains("Cont."),
        "PDF should paginate taxonomy alignment table across multiple pages"
    );
}

#[test]
fn test_pdf_finding_card_renders_taxa_pills() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");

    let finding = Finding {
        cwe_id: "CWE-094".to_string(),
        message: "Arbitrary code execution via eval".to_string(),
        file: PathBuf::from("vuln.py"),
        function: "execute_user_code".to_string(),
        code_flow: vec![
            CodeFlowStep {
                file: PathBuf::from("vuln.py"),
                line: 5,
                function: "execute_user_code".to_string(),
                message: "source: untrusted user payload".to_string(),
            },
            CodeFlowStep {
                file: PathBuf::from("vuln.py"),
                line: 12,
                function: "execute_user_code".to_string(),
                message: "sink: eval".to_string(),
            },
        ],
        level: "error",
    };

    let pdf_bytes = generate_pdf_report(&[finding], &rules, "test_target", "sarif")
        .expect("PDF generation should succeed");
    let pdf_str = String::from_utf8_lossy(&pdf_bytes);

    // Verify inline finding card taxonomy pills for CWE-094: CAPEC-242, T1059, AML.T0051
    assert!(
        pdf_str.contains("[CAPEC-242]"),
        "PDF finding card must contain inline [CAPEC-242] pill"
    );
    assert!(
        pdf_str.contains("[T1059]"),
        "PDF finding card must contain inline [T1059] pill"
    );
    assert!(
        pdf_str.contains("[AML.T0051]"),
        "PDF finding card must contain inline [AML.T0051] pill"
    );
}

#[test]
fn test_html_dashboard_renders_atlas_badges_and_links() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");

    let run = ScanRun {
        tool_version: "0.3.5".to_string(),
        findings: vec![Finding {
            cwe_id: "CWE-094".to_string(),
            message: "eval injection".to_string(),
            file: PathBuf::from("model_loader.py"),
            function: "load_model".to_string(),
            code_flow: vec![],
            level: "error",
        }],
        ..Default::default()
    };

    let html = render_html(&run, &rules, &[PathBuf::from(".")]);

    // Check for .atlas-badge CSS styling
    assert!(
        html.contains(".atlas-badge"),
        "HTML dashboard must include .atlas-badge CSS rule"
    );

    // Check for ATLAS badge pill link
    assert!(
        html.contains("https://atlas.mitre.org/techniques/AML.T0051/"),
        "HTML dashboard must contain link to MITRE ATLAS technique AML.T0051"
    );
    assert!(
        html.contains("taxa-badge atlas-badge"),
        "HTML dashboard must render badge with taxa-badge atlas-badge classes"
    );
}

#[test]
fn test_coverage_matrix_atlas_metrics_and_formatting() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let matrix = build_coverage_matrix(&rules);

    // Verify ATLAS KPI metrics
    assert!(
        matrix.total_attack_techniques > 0,
        "Total attack techniques should be non-zero"
    );
    assert!(
        matrix.total_atlas_techniques > 0,
        "Total ATLAS techniques should be non-zero"
    );

    // Verify Markdown format includes ATLAS column and technique
    let md = render_coverage_markdown(&matrix);
    assert!(
        md.contains("ATLAS"),
        "Markdown coverage matrix must contain ATLAS column"
    );
    assert!(
        md.contains("AML.T0051"),
        "Markdown coverage matrix must include AML.T0051"
    );
    assert!(
        md.contains("AML.T0010"),
        "Markdown coverage matrix must include AML.T0010"
    );

    // Verify HTML format includes ATLAS KPI and column
    let html = render_coverage_html(&matrix);
    assert!(
        html.contains("MITRE ATLAS Alignment"),
        "HTML coverage matrix must have MITRE ATLAS KPI card"
    );
    assert!(
        html.contains("AML.T0051"),
        "HTML coverage matrix must contain AML.T0051"
    );
    assert!(
        html.contains("tax-pill atlas"),
        "HTML coverage matrix must use tax-pill atlas styling"
    );
}

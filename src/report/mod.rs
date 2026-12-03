//! Markdown report and diagram rendering (contracts/markdown-report-shape.md).

pub mod compare;
pub mod coverage;
pub mod diagram;
pub mod escape;
pub mod html;
pub mod mitre;
pub mod pdf;
pub mod pr;

pub use crate::engine::model::{CodeFlowStep, CoverageGapFinding, Finding, ScanError, ScanRun};
pub use compare::{
    BenchmarkSuite, DepthResilienceEntry, GOLD_MATCH_LINE_TOLERANCE, GoldFinding,
    GoldStandardMetrics, LATENCY_CEILING_MS, RecallVerificationReport, ScannerBenchmarkEntry,
    VerifyRecallError, compute_mcc, get_benchmark_suite, render_compare_html,
    render_compare_json, render_compare_markdown, render_recall_verification_text,
    run_recall_verification, run_recall_verification_with_source_mode, score_against_gold,
    score_against_gold_with_negatives, score_flow_aware, score_flow_aware_with_negatives,
};
pub use coverage::{
    CoverageMatrix, CweCoverageEntry, LanguageCoverage, build_coverage_matrix,
    render_coverage_html, render_coverage_json, render_coverage_markdown,
};
pub use html::{render_html, render_html_from_sarif_json};
pub use pdf::{
    PdfDocument, PdfPage, Rgb, generate_pdf_report, render_pdf, render_pdf_from_sarif_json,
};

use std::path::{Path, PathBuf};

use crate::rules::RuleSet;
use escape::escape_markdown;

/// Converts findings and rules into a SARIF v2.1.0 `serde_json::Value` document.
pub fn findings_to_sarif(findings: &[Finding], rules: &RuleSet, root: &Path) -> serde_json::Value {
    let run = ScanRun {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        findings: findings.to_vec(),
        ..Default::default()
    };
    let doc = crate::sarif::to_sarif(&run, rules, &[root.to_path_buf()]);
    serde_json::to_value(&doc).unwrap_or(serde_json::Value::Null)
}

/// Returns the standard CWE name for known CWE IDs, or a fallback.
pub fn cwe_name(cwe_id: &str) -> &'static str {
    match cwe_id {
        "CWE-020" => "Improper Input Validation",
        "CWE-022" => "Path Traversal",
        "CWE-078" => "OS Command Injection",
        "CWE-079" => "Cross-Site Scripting",
        "CWE-089" => "SQL Injection",
        "CWE-090" => {
            "Improper Neutralization of Special Elements used in an LDAP Query (LDAP Injection)"
        }
        "CWE-094" => "Code Injection",
        "CWE-125" => "Out-of-bounds Read",
        "CWE-190" => "Integer Overflow or Wraparound",
        "CWE-269" => "Improper Privilege Management",
        "CWE-276" => "Incorrect Default Permissions",
        "CWE-287" => "Improper Authentication",
        "CWE-306" => "Missing Authentication for Critical Function",
        "CWE-327" => "Use of a Broken or Risky Cryptographic Algorithm",
        "CWE-328" => "Use of Weak Hash",
        "CWE-352" => "Cross-Site Request Forgery (CSRF)",
        "CWE-362" => {
            "Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)"
        }
        "CWE-416" => "Use After Free",
        "CWE-434" => "Unrestricted Upload of File with Dangerous Type",
        "CWE-476" => "NULL Pointer Dereference",
        "CWE-502" => "Deserialization of Untrusted Data",
        "CWE-601" => "URL Redirection to Untrusted Site (Open Redirect)",
        "CWE-611" => "Improper Restriction of XML External Entity Reference",
        "CWE-787" => "Out-of-bounds Write",
        "CWE-798" => "Use of Hard-coded Credentials",
        "CWE-862" => "Missing Authorization",
        "CWE-863" => "Incorrect Authorization",
        "CWE-918" => "Server-Side Request Forgery (SSRF)",
        "CWE-943" => "Improper Neutralization of Special Elements in Data Query Logic",
        _ => "Security Weakness",
    }
}

/// Renders a completed `ScanRun` into a human-readable Markdown report (contracts/markdown-report-shape.md).
pub fn render_markdown(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String {
    let mut out = String::new();

    // Title
    out.push_str("# flowscope Scan Report\n\n");

    // Summary paragraph
    let version = if run.tool_version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        &run.tool_version
    };

    if run.findings.is_empty() {
        out.push_str(&format!(
            "flowscope v{version} — No findings were reported.\n\n"
        ));
    } else if run.findings.len() == 1 {
        out.push_str(&format!("flowscope v{version} — 1 finding.\n\n"));
    } else {
        out.push_str(&format!(
            "flowscope v{version} — {} findings.\n\n",
            run.findings.len()
        ));
    }

    // Findings section (always present, FR-004)
    out.push_str("## Findings\n\n");
    if run.findings.is_empty() {
        out.push_str("No findings were reported.\n\n");
    } else {
        for finding in &run.findings {
            render_finding_into(&mut out, finding, rules, roots);
        }
    }

    // Coverage gaps section (omitted when empty)
    if !run.coverage_gaps.is_empty() {
        out.push_str("## Coverage Gaps\n\n");
        for gap in &run.coverage_gaps {
            render_coverage_gap_into(&mut out, gap);
        }
    }

    // Errors section (omitted when empty)
    if !run.errors.is_empty() {
        out.push_str("## Errors\n\n");
        for err in &run.errors {
            render_error_into(&mut out, err);
        }
    }

    out
}

fn render_finding_into(out: &mut String, finding: &Finding, rules: &RuleSet, roots: &[PathBuf]) {
    let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(1);
    let title = cwe_name(&finding.cwe_id);
    out.push_str(&format!(
        "### {}: {} — `{}` ({}:{})\n\n",
        finding.cwe_id,
        title,
        finding.function,
        finding.file.display(),
        sink_line
    ));

    out.push_str(&escape_markdown(finding.message.trim()));
    out.push_str("\n\n");

    for mapping in rules.attack_mappings_for(&finding.cwe_id) {
        if !mapping.attack_technique_ids.is_empty() {
            out.push_str(&format!(
                "**MITRE ATT&CK / CAPEC:** {} ({}) → {}\n\n",
                mapping.capec_id,
                mapping.capec_name,
                mapping.attack_technique_ids.join(", ")
            ));
        } else {
            out.push_str(&format!(
                "**MITRE ATT&CK / CAPEC:** {} ({})\n\n",
                mapping.capec_id, mapping.capec_name
            ));
        }
    }

    out.push_str("**Path:**\n\n");

    let ascii = diagram::render_ascii(&finding.code_flow, roots);
    out.push_str("```text\n");
    out.push_str(&ascii);
    out.push_str("```\n\n");

    let mermaid = diagram::render_mermaid(&finding.code_flow, roots);
    out.push_str(&mermaid);
    out.push('\n');
}

fn render_coverage_gap_into(out: &mut String, gap: &CoverageGapFinding) {
    out.push_str(&format!(
        "### Coverage Gap: `{}` ({}:{})\n\n",
        gap.function,
        gap.file.display(),
        gap.line
    ));
    let msg = format!(
        "Same-file summary computation for '{}' did not complete: {}. Cross-function findings \
         involving this function may be incomplete.",
        gap.function, gap.reason
    );
    out.push_str(&escape_markdown(&msg));
    out.push_str("\n\n");
}

fn render_error_into(out: &mut String, err: &ScanError) {
    out.push_str(&format!("### Error: {}\n\n", err.file.display()));
    out.push_str(&escape_markdown(&err.reason));
    out.push_str("\n\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::dfg::CodeFlowStep;

    fn dummy_step(file: &str, line: usize, function: &str, message: &str) -> CodeFlowStep {
        CodeFlowStep {
            file: PathBuf::from(file),
            line,
            function: function.to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn test_render_markdown_zero_findings() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            ..Default::default()
        };
        let rules = RuleSet::default();
        let report = render_markdown(&run, &rules, &[]);

        assert!(report.contains("# flowscope Scan Report"));
        assert!(report.contains("flowscope v0.1.0 — No findings were reported."));
        assert!(report.contains("## Findings\n\nNo findings were reported."));
        assert!(!report.contains("## Coverage Gaps"));
        assert!(!report.contains("## Errors"));
    }

    #[test]
    fn test_render_markdown_with_findings() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-078".to_string(),
                message: "os.system executes untrusted shell command".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![
                    dummy_step("entry.py", 5, "entry", "source: param host"),
                    dummy_step("entry.py", 10, "entry", "sink: os.system"),
                ],
                level: "error",
            }],
            ..Default::default()
        };
        let rules = RuleSet::default();
        let report = render_markdown(&run, &rules, &[]);

        assert!(report.contains("1 finding."));
        assert!(report.contains("### CWE-078: OS Command Injection — `entry` (entry.py:10)"));
        assert!(report.contains("os.system executes untrusted shell command"));
        assert!(report.contains("**Path:**"));
        assert!(report.contains("```text\n"));
        assert!(report.contains("```mermaid\nflowchart TD\n"));
    }

    #[test]
    fn test_render_markdown_coverage_gap_distinct() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![],
            coverage_gaps: vec![CoverageGapFinding {
                function: "complex_func".to_string(),
                file: PathBuf::from("complex.py"),
                reason: "work budget exceeded".to_string(),
                line: 42,
            }],
            ..Default::default()
        };
        let rules = RuleSet::default();
        let report = render_markdown(&run, &rules, &[]);

        assert!(report.contains("## Findings"));
        assert!(report.contains("## Coverage Gaps"));
        assert!(report.contains("### Coverage Gap: `complex_func` (complex.py:42)"));
        assert!(report.contains("work budget exceeded"));
    }

    #[test]
    fn test_render_markdown_error_distinct() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            errors: vec![ScanError {
                file: PathBuf::from("syntax_err.py"),
                reason: "failed to parse syntax".to_string(),
            }],
            ..Default::default()
        };
        let rules = RuleSet::default();
        let report = render_markdown(&run, &rules, &[]);

        assert!(report.contains("## Errors"));
        assert!(report.contains("### Error: syntax_err.py"));
        assert!(report.contains("failed to parse syntax"));
    }

    #[test]
    fn test_render_markdown_message_escaping() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-078".to_string(),
                message: "unescaped | `cmd` <tag>".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![
                    dummy_step("entry.py", 1, "entry", "src"),
                    dummy_step("entry.py", 2, "entry", "snk"),
                ],
                level: "error",
            }],
            ..Default::default()
        };
        let rules = RuleSet::default();
        let report = render_markdown(&run, &rules, &[]);

        assert!(report.contains(r"unescaped \| \`cmd\` \<tag\>"));
    }

    #[test]
    fn test_render_markdown_with_attack_mapping() {
        use crate::rules::{AttackMappingFile, CweAttackMapping, TaxonomyDefinition};

        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-078".to_string(),
                message: "os.system executes untrusted shell command".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![
                    dummy_step("entry.py", 1, "entry", "src"),
                    dummy_step("entry.py", 2, "entry", "snk"),
                ],
                level: "error",
            }],
            ..Default::default()
        };

        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![],
            attack_mappings: Some(AttackMappingFile {
                version: "mitre-test-v1".to_string(),
                taxonomies: vec![
                    TaxonomyDefinition {
                        name: "CAPEC".to_string(),
                        version: "3.9".to_string(),
                        organization: "MITRE".to_string(),
                        guid: None,
                        information_uri: None,
                    },
                    TaxonomyDefinition {
                        name: "ATT&CK".to_string(),
                        version: "v14".to_string(),
                        organization: "MITRE".to_string(),
                        guid: None,
                        information_uri: None,
                    },
                ],
                mappings: vec![CweAttackMapping {
                    cwe_id: "CWE-078".to_string(),
                    capec_id: "CAPEC-88".to_string(),
                    capec_name: "OS Command Injection".to_string(),
                    attack_technique_ids: vec!["T1059".to_string(), "T1059.004".to_string()],
                    atlas_technique_ids: vec![],
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };

        let report = render_markdown(&run, &rules, &[]);
        assert!(report.contains(
            "**MITRE ATT&CK / CAPEC:** CAPEC-88 (OS Command Injection) → T1059, T1059.004"
        ));
    }

    #[test]
    fn test_render_markdown_unmapped_cwe_omits_annotation() {
        use crate::rules::AttackMappingFile;

        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-999".to_string(),
                message: "unmapped issue".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![
                    dummy_step("entry.py", 1, "entry", "src"),
                    dummy_step("entry.py", 2, "entry", "snk"),
                ],
                level: "error",
            }],
            ..Default::default()
        };

        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![],
            attack_mappings: Some(AttackMappingFile {
                version: "mitre-test-v1".to_string(),
                taxonomies: vec![],
                mappings: vec![],
            }),
            ..Default::default()
        };

        let report = render_markdown(&run, &rules, &[]);
        assert!(!report.contains("MITRE ATT&CK / CAPEC"));
    }
}

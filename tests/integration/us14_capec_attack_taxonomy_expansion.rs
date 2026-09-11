//! Phase 14: Comprehensive MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion.
//! End-to-end integration tests verifying:
//! 1. Multi-language fixture scans (Python, JS/TS, Go) emitting strict SARIF v2.1.0 with 4 formal taxonomies,
//!    relationships, tags, taxa metadata, and MITRE ATLAS AI security mappings.
//! 2. `flowscope coverage` output listing all 26 CWEs and tracking ATLAS KPIs in JSON and Markdown formats.
//! 3. `flowscope report` generating interactive HTML dashboards and multi-page PDF reports with inline taxa badge pills.

#[path = "../common/mod.rs"]
mod common;

use common::{run_raw, run_scan};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("failed to create temp directory");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_e2e_multilanguage_scan_sarif_taxonomy_conformance() {
    let temp_guard = TempDirGuard::new("flowscope_e2e_taxonomy");
    let root = &temp_guard.path;

    // 1. Python service: Code Injection (CWE-094) and Insecure Deserialization (CWE-502)
    // Both CWE-094 and CWE-502 have formal MITRE ATLAS AI taxonomy mappings (AML.T0051 and AML.T0010).
    let py_file = root.join("analytics.py");
    fs::write(
        &py_file,
        r#"import pickle

def evaluate_expression(user_expr):
    # CWE-094 -> CAPEC-242, T1059, AML.T0051
    return eval(user_expr)

def deserialize_model(model_blob):
    # CWE-502 -> CAPEC-586, T1059, T1190, AML.T0010
    return pickle.loads(model_blob)
"#,
    )
    .expect("write analytics.py");

    // 2. JavaScript / Express service: Command Injection (CWE-078) and SQL Injection (CWE-089)
    let js_file = root.join("server.js");
    fs::write(
        &js_file,
        r#"const express = require('express');
const { exec } = require('child_process');
const db = require('./db');
const app = express();

app.post('/diagnostics', (req, res) => {
    // CWE-078 -> CAPEC-88, T1059, T1059.004
    const host = req.body.host;
    exec("ping -c 1 " + host);
});

app.get('/users', (req, res) => {
    // CWE-089 -> CAPEC-66, T1190
    const query = `SELECT * FROM users WHERE name = '${req.query.name}'`;
    db.query(query);
});
"#,
    )
    .expect("write server.js");

    // 3. Go microservice: Path Traversal (CWE-022)
    let go_file = root.join("storage.go");
    fs::write(
        &go_file,
        r#"package main

import (
    "net/http"
    "os"
)

func DownloadBlob(w http.ResponseWriter, r *http.Request) {
    // CWE-022 -> CAPEC-126, T1083, T1005
    targetFile := r.FormValue("file")
    data, _ := os.ReadFile(targetFile)
    w.Write(data)
}
"#,
    )
    .expect("write storage.go");

    let outcome = run_scan(&[root]);
    assert_eq!(outcome.exit_code, 0, "Scan must exit with code 0");

    let run = &outcome.sarif["runs"][0];

    // --- Verification 1: 4 Formal Taxonomies in run.taxonomies ---
    let taxonomies = run["taxonomies"].as_array().expect("runs[0].taxonomies");
    assert_eq!(
        taxonomies.len(),
        4,
        "SARIF must declare 4 formal taxonomies: CWE, CAPEC, ATT&CK, ATLAS"
    );

    assert_eq!(taxonomies[0]["name"], "CWE");
    assert_eq!(taxonomies[0]["version"], "4.13");
    assert_eq!(taxonomies[0]["organization"], "MITRE");
    assert_eq!(
        taxonomies[0]["guid"],
        "c0e86b24-42f4-41d3-9821-6b94e019b881"
    );

    assert_eq!(taxonomies[1]["name"], "CAPEC");
    assert_eq!(taxonomies[1]["version"], "3.9");
    assert_eq!(taxonomies[1]["organization"], "MITRE");
    assert_eq!(
        taxonomies[1]["guid"],
        "747285a8-c2b6-455b-8d19-4a47bc3c0250"
    );

    assert_eq!(taxonomies[2]["name"], "ATT&CK");
    assert_eq!(taxonomies[2]["version"], "v14");
    assert_eq!(taxonomies[2]["organization"], "MITRE");
    assert_eq!(
        taxonomies[2]["guid"],
        "3d640248-2e06-4b68-b7a4-8ec5e7f12e2e"
    );

    assert_eq!(taxonomies[3]["name"], "ATLAS");
    assert_eq!(taxonomies[3]["version"], "v4.0");
    assert_eq!(taxonomies[3]["organization"], "MITRE");
    assert_eq!(
        taxonomies[3]["guid"],
        "9b87f431-7e82-411a-b62a-89a1843bcf20"
    );

    // --- Verification 2: driver.supportedTaxonomies with indices 0, 1, 2, 3 ---
    let supported = run["tool"]["driver"]["supportedTaxonomies"]
        .as_array()
        .expect("driver.supportedTaxonomies");
    assert_eq!(supported.len(), 4);
    assert_eq!(supported[0]["name"], "CWE");
    assert_eq!(supported[0]["index"], 0);
    assert_eq!(
        supported[0]["guid"],
        "c0e86b24-42f4-41d3-9821-6b94e019b881"
    );

    assert_eq!(supported[1]["name"], "CAPEC");
    assert_eq!(supported[1]["index"], 1);
    assert_eq!(
        supported[1]["guid"],
        "747285a8-c2b6-455b-8d19-4a47bc3c0250"
    );

    assert_eq!(supported[2]["name"], "ATT&CK");
    assert_eq!(supported[2]["index"], 2);
    assert_eq!(
        supported[2]["guid"],
        "3d640248-2e06-4b68-b7a4-8ec5e7f12e2e"
    );

    assert_eq!(supported[3]["name"], "ATLAS");
    assert_eq!(supported[3]["index"], 3);
    assert_eq!(
        supported[3]["guid"],
        "9b87f431-7e82-411a-b62a-89a1843bcf20"
    );

    // --- Verification 3: driver.rules relationships and properties.tags ---
    let driver_rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("driver.rules");

    // Invariant rule CWE-287 must be present in driver.rules
    let cwe_287 = driver_rules
        .iter()
        .find(|r| r["id"] == "CWE-287")
        .expect("CWE-287 invariant rule must be in driver.rules");
    assert!(cwe_287["relationships"].is_array());
    assert!(cwe_287["properties"]["tags"].is_array());

    // Taint sink rule CWE-094 relationships & tags (including ATLAS)
    let cwe_094_rule = driver_rules
        .iter()
        .find(|r| r["id"] == "CWE-094")
        .expect("CWE-094 rule must be in driver.rules");
    let rels_094 = cwe_094_rule["relationships"]
        .as_array()
        .expect("CWE-094 relationships");

    assert!(rels_094.iter().any(|rel| {
        rel["target"]["id"] == "CWE-094"
            && rel["target"]["toolComponent"]["name"] == "CWE"
            && rel["target"]["toolComponent"]["index"] == 0
    }));
    assert!(rels_094.iter().any(|rel| {
        rel["target"]["id"] == "CAPEC-242"
            && rel["target"]["toolComponent"]["name"] == "CAPEC"
            && rel["target"]["toolComponent"]["index"] == 1
    }));
    assert!(rels_094.iter().any(|rel| {
        rel["target"]["id"] == "T1059"
            && rel["target"]["toolComponent"]["name"] == "ATT&CK"
            && rel["target"]["toolComponent"]["index"] == 2
    }));
    assert!(rels_094.iter().any(|rel| {
        rel["target"]["id"] == "AML.T0051"
            && rel["target"]["toolComponent"]["name"] == "ATLAS"
            && rel["target"]["toolComponent"]["index"] == 3
    }));

    let tags_094: Vec<&str> = cwe_094_rule["properties"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t.as_str())
        .collect();
    assert!(tags_094.contains(&"security"));
    assert!(tags_094.contains(&"CWE-094"));
    assert!(tags_094.contains(&"CAPEC-242"));
    assert!(tags_094.contains(&"T1059"));
    assert!(tags_094.contains(&"AML.T0051"));

    // --- Verification 4: result.taxa on multi-language findings ---
    let results = run["results"].as_array().expect("runs[0].results");
    assert!(!results.is_empty(), "Findings must be detected");

    // Check that every finding has valid taxa metadata
    for res in results {
        let rule_id = res["ruleId"].as_str().unwrap();
        let taxa = res["taxa"]
            .as_array()
            .unwrap_or_else(|| panic!("Finding {rule_id} missing taxa array"));
        assert!(!taxa.is_empty(), "Taxa array for {rule_id} must not be empty");

        for taxon in taxa {
            let tc_name = taxon["toolComponent"]["name"].as_str().unwrap();
            let tc_idx = taxon["toolComponent"]["index"].as_u64().unwrap();
            match tc_name {
                "CWE" => assert_eq!(tc_idx, 0),
                "CAPEC" => assert_eq!(tc_idx, 1),
                "ATT&CK" => assert_eq!(tc_idx, 2),
                "ATLAS" => assert_eq!(tc_idx, 3),
                other => panic!("Unexpected taxonomy name in result.taxa: {other}"),
            }
        }
    }

    // Check ATLAS mapping on CWE-094 finding
    let finding_094 = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-094")
        .expect("CWE-094 finding must be present");
    let taxa_094 = finding_094["taxa"].as_array().unwrap();
    let atlas_taxon_094 = taxa_094
        .iter()
        .find(|t| t["toolComponent"]["name"] == "ATLAS")
        .expect("CWE-094 finding must have ATLAS taxon");
    assert_eq!(atlas_taxon_094["id"], "AML.T0051");
    assert_eq!(atlas_taxon_094["toolComponent"]["index"], 3);

    // Check ATLAS mapping on CWE-502 finding
    let finding_502 = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-502")
        .expect("CWE-502 finding must be present");
    let taxa_502 = finding_502["taxa"].as_array().unwrap();
    let atlas_taxon_502 = taxa_502
        .iter()
        .find(|t| t["toolComponent"]["name"] == "ATLAS")
        .expect("CWE-502 finding must have ATLAS taxon");
    assert_eq!(atlas_taxon_502["id"], "AML.T0010");
    assert_eq!(atlas_taxon_502["toolComponent"]["index"], 3);

    // Check other multi-language findings (CWE-078, CWE-022)
    assert!(results.iter().any(|r| r["ruleId"] == "CWE-078"));
    assert!(results.iter().any(|r| r["ruleId"] == "CWE-022"));
}

#[test]
fn test_e2e_cli_coverage_matrix_all_26_cwes_and_atlas_metrics() {
    // 1. JSON Coverage output
    let json_outcome = run_raw(&["coverage", "--format", "json"]);
    assert_eq!(
        json_outcome.exit_code, 0,
        "flowscope coverage --format json must succeed"
    );

    let matrix: Value = serde_json::from_str(&json_outcome.stdout)
        .expect("coverage JSON must be valid JSON");

    // Phase 23, Task 3 (.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-
    // benchmarking/task-3-brief.md) added CWE-090 (LDAP Injection), CWE-611 (XXE), and CWE-943
    // (NoSQL Injection) to loader::IN_SCOPE_CWES, raising the original 26 in-scope CWEs to 29.
    assert_eq!(
        matrix["total_cwes"], 29,
        "Must track all 29 recognized CWEs"
    );
    assert_eq!(
        matrix["total_atlas_techniques"], 2,
        "Must track 2 MITRE ATLAS techniques (AML.T0051 and AML.T0010)"
    );

    let cwe_entries = matrix["cwe_entries"].as_array().expect("cwe_entries");
    assert_eq!(cwe_entries.len(), 29);

    let expected_cwes = [
        "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094",
        "CWE-125", "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306",
        "CWE-327", "CWE-328", "CWE-352", "CWE-362", "CWE-416", "CWE-434",
        "CWE-476", "CWE-502", "CWE-601", "CWE-787", "CWE-798", "CWE-862",
        "CWE-863", "CWE-918",
    ];

    for cwe in &expected_cwes {
        let entry = cwe_entries
            .iter()
            .find(|e| e["cwe_id"] == *cwe)
            .unwrap_or_else(|| panic!("Coverage matrix missing entry for {cwe}"));
        assert!(
            !entry["capec_ids"].as_array().unwrap().is_empty(),
            "CWE {cwe} must have mapped CAPEC IDs"
        );
        assert!(
            !entry["attack_techniques"].as_array().unwrap().is_empty(),
            "CWE {cwe} must have mapped ATT&CK technique IDs"
        );
    }

    // Verify specific ATLAS entries
    let entry_094 = cwe_entries
        .iter()
        .find(|e| e["cwe_id"] == "CWE-094")
        .unwrap();
    assert_eq!(
        entry_094["atlas_techniques"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["AML.T0051"]
    );

    let entry_502 = cwe_entries
        .iter()
        .find(|e| e["cwe_id"] == "CWE-502")
        .unwrap();
    assert_eq!(
        entry_502["atlas_techniques"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["AML.T0010"]
    );

    // 2. Markdown Coverage output
    let md_outcome = run_raw(&["coverage", "--format", "markdown"]);
    assert_eq!(
        md_outcome.exit_code, 0,
        "flowscope coverage --format markdown must succeed"
    );

    assert!(md_outcome.stdout.contains("29 CWEs"));
    assert!(md_outcome.stdout.contains("2 MITRE ATLAS Techniques"));
    assert!(md_outcome.stdout.contains("| ATLAS |"));
    assert!(md_outcome.stdout.contains("AML.T0051"));
    assert!(md_outcome.stdout.contains("AML.T0010"));

    for cwe in &expected_cwes {
        assert!(
            md_outcome.stdout.contains(cwe),
            "Markdown coverage matrix must list {cwe}"
        );
    }
}

#[test]
fn test_e2e_cli_report_html_and_multipage_pdf() {
    let temp_guard = TempDirGuard::new("flowscope_e2e_report");
    let root = &temp_guard.path;

    // Scan a fixture file with CWE-094 to produce SARIF with ATLAS taxa
    let py_file = root.join("vuln.py");
    fs::write(
        &py_file,
        r#"def run_eval(user_code):
    return eval(user_code)
"#,
    )
    .expect("write vuln.py");

    let scan_outcome = run_scan(&[&py_file]);
    assert_eq!(scan_outcome.exit_code, 0);

    let sarif_path = root.join("results.sarif");
    fs::write(
        &sarif_path,
        serde_json::to_string_pretty(&scan_outcome.sarif).unwrap(),
    )
    .expect("write results.sarif");

    // 1. Generate HTML Report via CLI
    let html_path = root.join("report.html");
    let html_outcome = run_raw(&[
        "report",
        sarif_path.to_str().unwrap(),
        "--format",
        "html",
        "-o",
        html_path.to_str().unwrap(),
    ]);
    assert_eq!(
        html_outcome.exit_code, 0,
        "flowscope report --format html must succeed, stderr: {}",
        html_outcome.stderr
    );
    assert!(html_path.exists(), "HTML report file must be written");

    let html_content = fs::read_to_string(&html_path).expect("read HTML report");
    assert!(
        html_content.contains(".atlas-badge"),
        "HTML must contain .atlas-badge CSS rule"
    );
    assert!(
        html_content.contains("https://atlas.mitre.org/techniques/AML.T0051/"),
        "HTML must contain link to MITRE ATLAS technique"
    );
    assert!(
        html_content.contains("taxa-badge atlas-badge"),
        "HTML must contain taxa-badge atlas-badge pill classes"
    );
    assert!(
        html_content.contains("Coverage Matrix (26 CWEs)"),
        "HTML must include 26 CWEs coverage matrix tab"
    );
    assert!(
        html_content.contains("MITRE ATLAS Techniques"),
        "HTML matrix table must have MITRE ATLAS Techniques column"
    );

    // 2. Generate PDF Report via CLI
    let pdf_path = root.join("report.pdf");
    let pdf_outcome = run_raw(&[
        "report",
        sarif_path.to_str().unwrap(),
        "--format",
        "pdf",
        "-o",
        pdf_path.to_str().unwrap(),
    ]);
    assert_eq!(
        pdf_outcome.exit_code, 0,
        "flowscope report --format pdf must succeed, stderr: {}",
        pdf_outcome.stderr
    );
    assert!(pdf_path.exists(), "PDF report file must be written");

    let pdf_bytes = fs::read(&pdf_path).expect("read PDF report");
    assert!(
        pdf_bytes.starts_with(b"%PDF-1.4"),
        "Generated PDF must start with %PDF-1.4 header"
    );

    let pdf_str = String::from_utf8_lossy(&pdf_bytes);

    // Verify inline finding card taxa pills rendered in PDF
    assert!(
        pdf_str.contains("[CAPEC-242]"),
        "PDF must contain inline finding card pill [CAPEC-242]"
    );
    assert!(
        pdf_str.contains("[T1059]"),
        "PDF must contain inline finding card pill [T1059]"
    );
    assert!(
        pdf_str.contains("[AML.T0051]"),
        "PDF must contain inline finding card pill [AML.T0051]"
    );

    // Verify pagination across multiple pages in PDF
    assert!(
        pdf_str.contains("MITRE ATT&CK & CAPEC TAXONOMY ALIGNMENT \\(Cont.\\)")
            || pdf_str.contains("Cont."),
        "PDF must dynamically paginate taxonomy table with continuation header"
    );

    // All 26 CWEs must appear in PDF taxonomy table
    let expected_cwes = [
        "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094",
        "CWE-125", "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306",
        "CWE-327", "CWE-328", "CWE-352", "CWE-362", "CWE-416", "CWE-434",
        "CWE-476", "CWE-502", "CWE-601", "CWE-787", "CWE-798", "CWE-862",
        "CWE-863", "CWE-918",
    ];
    for cwe in &expected_cwes {
        assert!(
            pdf_str.contains(cwe),
            "PDF taxonomy alignment table must contain {cwe}"
        );
    }
}

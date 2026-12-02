//! RULE-01 / RULE-02: Go and JavaScript/TypeScript rule packs cover the Python
//! CWE set, or name the gap in `unsupported.txt`. Each new rule has a vulnerable
//! fixture that reports that CWE and a safe fixture that does not.
#[path = "../common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{contains_rule, repo_root, run_scan};

fn assert_pair(vuln: &str, safe: &str, cwe: &str) {
    let root = repo_root();
    let vuln_path = root.join(vuln);
    let safe_path = root.join(safe);
    let vuln_out = run_scan(&[&vuln_path]);
    assert!(
        contains_rule(&vuln_out.sarif, cwe),
        "expected {cwe} in {vuln}\nstderr: {}",
        vuln_out.stderr
    );
    let safe_out = run_scan(&[&safe_path]);
    assert!(
        !contains_rule(&safe_out.sarif, cwe),
        "safe fixture {safe} reported {cwe}"
    );
}

#[test]
fn go_and_js_fixtures_match_rule_id() {
    let cases = [
        (
            "tests/fixtures/rulepack/go/cwe-020/vuln.go",
            "tests/fixtures/rulepack/go/cwe-020/safe.go",
            "CWE-020",
        ),
        (
            "tests/fixtures/rulepack/go/cwe-434/vuln.go",
            "tests/fixtures/rulepack/go/cwe-434/safe.go",
            "CWE-434",
        ),
        (
            "tests/fixtures/rulepack/go/cwe-502/vuln.go",
            "tests/fixtures/rulepack/go/cwe-502/safe.go",
            "CWE-502",
        ),
        (
            "tests/fixtures/rulepack/go/cwe-918/vuln.go",
            "tests/fixtures/rulepack/go/cwe-918/safe.go",
            "CWE-918",
        ),
        (
            "tests/fixtures/rulepack/go/cwe-094/vuln.go",
            "tests/fixtures/rulepack/go/cwe-094/safe.go",
            "CWE-094",
        ),
        (
            "tests/fixtures/rulepack/javascript/cwe-020/vuln.js",
            "tests/fixtures/rulepack/javascript/cwe-020/safe.js",
            "CWE-020",
        ),
        (
            "tests/fixtures/rulepack/javascript/cwe-434/vuln.js",
            "tests/fixtures/rulepack/javascript/cwe-434/safe.js",
            "CWE-434",
        ),
        (
            "tests/fixtures/rulepack/javascript/cwe-502/vuln.js",
            "tests/fixtures/rulepack/javascript/cwe-502/safe.js",
            "CWE-502",
        ),
        (
            "tests/fixtures/rulepack/javascript/cwe-918/vuln.js",
            "tests/fixtures/rulepack/javascript/cwe-918/safe.js",
            "CWE-918",
        ),
        (
            "tests/fixtures/rulepack/typescript/cwe-020/vuln.ts",
            "tests/fixtures/rulepack/typescript/cwe-020/safe.ts",
            "CWE-020",
        ),
        (
            "tests/fixtures/rulepack/typescript/cwe-434/vuln.ts",
            "tests/fixtures/rulepack/typescript/cwe-434/safe.ts",
            "CWE-434",
        ),
        (
            "tests/fixtures/rulepack/typescript/cwe-502/vuln.ts",
            "tests/fixtures/rulepack/typescript/cwe-502/safe.ts",
            "CWE-502",
        ),
        (
            "tests/fixtures/rulepack/typescript/cwe-918/vuln.ts",
            "tests/fixtures/rulepack/typescript/cwe-918/safe.ts",
            "CWE-918",
        ),
    ];
    for (vuln, safe, cwe) in cases {
        assert_pair(vuln, safe, cwe);
    }
}

fn cwe_ids_in_rules(dir: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.extension().is_none_or(|e| e != "yaml") {
            continue;
        }
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for line in text.lines() {
            let trimmed = line.trim().trim_start_matches('-').trim();
            if let Some(rest) = trimmed.strip_prefix("cwe_id:") {
                let id = rest.trim();
                if id.starts_with("CWE-") {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    ids
}

fn unsupported_ids(path: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("CWE-"))
        .map(str::to_string)
        .collect()
}

#[test]
fn language_cwe_matrix_covers_python_or_marks_unsupported() {
    let root = repo_root();
    let python = cwe_ids_in_rules(&root.join("rules/python"));
    assert!(!python.is_empty(), "python rules should declare CWE ids");
    for lang in ["javascript", "go"] {
        let rules = cwe_ids_in_rules(&root.join("rules").join(lang));
        let unsupported = unsupported_ids(&root.join("rules").join(lang).join("unsupported.txt"));
        let mut missing = Vec::new();
        for cwe in &python {
            if !rules.contains(cwe) && !unsupported.contains(cwe) {
                missing.push(cwe.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "{lang} is missing a rule or an unsupported marker for: {}",
            missing.join(", ")
        );
        for cwe in &unsupported {
            assert!(
                !rules.contains(cwe),
                "{lang} marks {cwe} unsupported but also has a rule for it"
            );
            assert!(
                python.contains(cwe),
                "{lang} marks {cwe} unsupported, but Python has no such rule"
            );
        }
    }
}

#[test]
fn coverage_matrix_lists_each_language() {
    let root = repo_root();
    let matrix = coverage_matrix(&root);
    assert!(matrix.contains("javascript"), "{matrix}");
    assert!(matrix.contains("go"), "{matrix}");
    assert!(matrix.contains("CWE-020"), "{matrix}");
    assert!(matrix.contains("unsupported"), "{matrix}");
}

fn coverage_matrix(root: &Path) -> String {
    let mut out = String::from("language x CWE\n");
    let python = cwe_ids_in_rules(&root.join("rules/python"));
    for lang in ["python", "javascript", "go"] {
        let rules = cwe_ids_in_rules(&root.join("rules").join(lang));
        let unsupported_path = root.join("rules").join(lang).join("unsupported.txt");
        let unsupported = if unsupported_path.exists() {
            unsupported_ids(&unsupported_path)
        } else {
            BTreeSet::new()
        };
        for cwe in &python {
            let cell = if rules.contains(cwe) {
                "rule"
            } else if unsupported.contains(cwe) {
                "unsupported"
            } else {
                "missing"
            };
            out.push_str(&format!("{lang} {cwe} {cell}\n"));
        }
    }
    out
}

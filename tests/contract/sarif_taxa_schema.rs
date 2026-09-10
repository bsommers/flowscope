//! Contract test for SARIF v2.1.0 supportedTaxonomies, taxonomies, and result.taxa.
//! (contracts/sarif-taxa-schema.md)

#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

#[test]
fn sarif_output_contains_valid_taxonomy_declarations_and_result_taxa() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);
    let doc = &outcome.sarif;

    assert_eq!(doc["version"], "2.1.0");

    let run = &doc["runs"][0];
    let driver = &run["tool"]["driver"];

    // 1. supportedTaxonomies
    let supported = driver["supportedTaxonomies"]
        .as_array()
        .expect("supportedTaxonomies should be an array");
    assert_eq!(supported.len(), 4);
    let names: Vec<&str> = supported
        .iter()
        .map(|t| t["name"].as_str().expect("taxonomy name should be string"))
        .collect();
    assert!(names.contains(&"CAPEC"));
    assert!(names.contains(&"ATT&CK"));
    assert!(names.contains(&"CWE"));
    assert!(names.contains(&"ATLAS"));

    // 2. taxonomies
    let taxonomies = run["taxonomies"]
        .as_array()
        .expect("taxonomies should be an array");
    assert_eq!(taxonomies.len(), 4);
    let capec_tax = taxonomies
        .iter()
        .find(|t| t["name"] == "CAPEC")
        .expect("CAPEC taxonomy definition missing");
    assert_eq!(capec_tax["version"], "3.9");
    assert_eq!(capec_tax["organization"], "MITRE");

    let attack_tax = taxonomies
        .iter()
        .find(|t| t["name"] == "ATT&CK")
        .expect("ATT&CK taxonomy definition missing");
    assert_eq!(attack_tax["version"], "v14");
    assert_eq!(attack_tax["organization"], "MITRE");

    // 3. result.taxa
    let results = run["results"]
        .as_array()
        .expect("results should be an array");
    let cwe_078_res = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("CWE-078 finding expected");

    let taxa = cwe_078_res["taxa"]
        .as_array()
        .expect("result.taxa should be an array");
    assert!(!taxa.is_empty());

    // Check structure of each taxa reference
    for taxon in taxa {
        assert!(taxon["id"].is_string());
        let tc = &taxon["toolComponent"];
        assert!(tc.is_object());
        let tc_name = tc["name"]
            .as_str()
            .expect("toolComponent.name must be string");
        assert!(tc_name == "CAPEC" || tc_name == "ATT&CK" || tc_name == "CWE" || tc_name == "ATLAS");
    }

    // Verify exact expected taxa for CWE-078
    let cwe_ref = taxa.iter().find(|t| t["toolComponent"]["name"] == "CWE");
    assert_eq!(cwe_ref.unwrap()["id"], "CWE-078");

    let capec_ref = taxa.iter().find(|t| t["toolComponent"]["name"] == "CAPEC");
    assert_eq!(capec_ref.unwrap()["id"], "CAPEC-88");

    let attack_refs: Vec<&str> = taxa
        .iter()
        .filter(|t| t["toolComponent"]["name"] == "ATT&CK")
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert!(attack_refs.contains(&"T1059"));
    assert!(attack_refs.contains(&"T1059.004"));
}

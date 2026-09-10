use flowscope::report::{Finding, findings_to_sarif};
use flowscope::rules::loader::load_rules;
use std::path::{Path, PathBuf};

#[test]
fn test_sarif_taxonomies_indices_and_relationships() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let sarif_val = findings_to_sarif(&[], &rules, Path::new("."));
    let run = &sarif_val["runs"][0];

    // Check taxonomies array
    let taxonomies = run["taxonomies"].as_array().expect("taxonomies array");
    assert_eq!(taxonomies.len(), 4, "Must have CWE, CAPEC, ATT&CK, ATLAS taxonomies");
    assert_eq!(taxonomies[0]["name"], "CWE");
    assert_eq!(taxonomies[1]["name"], "CAPEC");
    assert_eq!(taxonomies[2]["name"], "ATT&CK");
    assert_eq!(taxonomies[3]["name"], "ATLAS");

    // Check supportedTaxonomies indices
    let supported = run["tool"]["driver"]["supportedTaxonomies"]
        .as_array()
        .expect("supportedTaxonomies");
    assert_eq!(supported.len(), 4);
    assert_eq!(supported[0]["name"], "CWE");
    assert_eq!(supported[0]["index"], 0);
    assert_eq!(supported[1]["name"], "CAPEC");
    assert_eq!(supported[1]["index"], 1);
    assert_eq!(supported[2]["name"], "ATT&CK");
    assert_eq!(supported[2]["index"], 2);
    assert_eq!(supported[3]["name"], "ATLAS");
    assert_eq!(supported[3]["index"], 3);

    // Check invariant rules in driver.rules
    let driver_rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("driver.rules");
    let cwe_287_rule = driver_rules
        .iter()
        .find(|r| r["id"] == "CWE-287")
        .expect("CWE-287 invariant rule must be in driver.rules");
    assert!(cwe_287_rule["relationships"].is_array());
    assert!(cwe_287_rule["properties"]["tags"].is_array());

    // Check relationships in a driver rule (e.g. CWE-078)
    let cwe_078_rule = driver_rules
        .iter()
        .find(|r| r["id"] == "CWE-078")
        .expect("CWE-078 rule must be in driver.rules");
    let relationships = cwe_078_rule["relationships"]
        .as_array()
        .expect("relationships array");
    let cwe_rel = relationships
        .iter()
        .find(|rel| rel["target"]["toolComponent"]["name"] == "CWE")
        .expect("CWE relationship");
    assert_eq!(cwe_rel["target"]["id"], "CWE-078");
    assert_eq!(cwe_rel["target"]["toolComponent"]["index"], 0);

    let capec_rel = relationships
        .iter()
        .find(|rel| rel["target"]["toolComponent"]["name"] == "CAPEC")
        .expect("CAPEC relationship");
    assert_eq!(capec_rel["target"]["id"], "CAPEC-88");
    assert_eq!(capec_rel["target"]["toolComponent"]["index"], 1);

    let attack_rel = relationships
        .iter()
        .find(|rel| rel["target"]["toolComponent"]["name"] == "ATT&CK")
        .expect("ATT&CK relationship");
    assert_eq!(attack_rel["target"]["id"], "T1059");
    assert_eq!(attack_rel["target"]["toolComponent"]["index"], 2);

    let tags = cwe_078_rule["properties"]["tags"]
        .as_array()
        .expect("tags array");
    let tag_strs: Vec<&str> = tags.iter().filter_map(|t| t.as_str()).collect();
    assert!(tag_strs.contains(&"security"));
    assert!(tag_strs.contains(&"CWE-078"));
    assert!(tag_strs.contains(&"CAPEC-88"));
    assert!(tag_strs.contains(&"T1059"));

    // Check result.taxa with a finding
    let sample_finding = Finding {
        cwe_id: "CWE-094".to_string(),
        message: "Code injection via eval".to_string(),
        file: PathBuf::from("vuln.py"),
        function: "execute_code".to_string(),
        code_flow: vec![],
        level: "error",
    };
    let sarif_finding_val = findings_to_sarif(&[sample_finding], &rules, Path::new("."));
    let result = &sarif_finding_val["runs"][0]["results"][0];
    let taxa = result["taxa"].as_array().expect("result.taxa");

    // Must have CWE, CAPEC, ATT&CK, and ATLAS taxa
    let cwe_taxon = taxa
        .iter()
        .find(|t| t["toolComponent"]["name"] == "CWE")
        .expect("CWE taxon");
    assert_eq!(cwe_taxon["id"], "CWE-094");
    assert_eq!(cwe_taxon["toolComponent"]["index"], 0);

    let capec_taxon = taxa
        .iter()
        .find(|t| t["toolComponent"]["name"] == "CAPEC")
        .expect("CAPEC taxon");
    assert_eq!(capec_taxon["id"], "CAPEC-242");
    assert_eq!(capec_taxon["toolComponent"]["index"], 1);

    let attack_taxon = taxa
        .iter()
        .find(|t| t["toolComponent"]["name"] == "ATT&CK")
        .expect("ATT&CK taxon");
    assert_eq!(attack_taxon["id"], "T1059");
    assert_eq!(attack_taxon["toolComponent"]["index"], 2);

    let atlas_taxon = taxa
        .iter()
        .find(|t| t["toolComponent"]["name"] == "ATLAS")
        .expect("ATLAS taxon");
    assert_eq!(atlas_taxon["id"], "AML.T0051");
    assert_eq!(atlas_taxon["toolComponent"]["index"], 3);
}

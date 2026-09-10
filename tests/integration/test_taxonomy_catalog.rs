use flowscope::rules::loader::load_rules;
use std::path::Path;

#[test]
fn test_all_26_cwes_have_valid_mappings() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let mappings = rules.attack_mappings.as_ref().expect("Attack mappings not loaded");
    
    let recognized_cwes = [
        "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094",
        "CWE-125", "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306",
        "CWE-327", "CWE-328", "CWE-352", "CWE-362", "CWE-416", "CWE-434",
        "CWE-476", "CWE-502", "CWE-601", "CWE-787", "CWE-798", "CWE-862",
        "CWE-863", "CWE-918",
    ];

    for cwe in &recognized_cwes {
        let mapping = mappings.mappings.iter().find(|m| m.cwe_id == *cwe);
        assert!(mapping.is_some(), "CWE {} missing from mitre.json", cwe);
        let m = mapping.unwrap();
        assert!(m.capec_id.starts_with("CAPEC-"), "Invalid CAPEC for {}", cwe);
        assert!(!m.attack_technique_ids.is_empty(), "Missing ATT&CK techniques for {}", cwe);
    }
}

#[test]
fn test_taxonomies_metadata_and_atlas_mappings() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let mappings = rules.attack_mappings.as_ref().expect("Attack mappings not loaded");

    assert_eq!(mappings.version, "mitre-capec-3.9-attack-v14-atlas-4.0");
    assert_eq!(mappings.taxonomies.len(), 4);

    let cwe_tax = mappings.taxonomies.iter().find(|t| t.name == "CWE").expect("CWE taxonomy");
    assert_eq!(cwe_tax.version, "4.13");
    assert_eq!(cwe_tax.guid.as_deref(), Some("c0e86b24-42f4-41d3-9821-6b94e019b881"));
    assert_eq!(cwe_tax.information_uri.as_deref(), Some("https://cwe.mitre.org/data/definitions/"));

    let capec_tax = mappings.taxonomies.iter().find(|t| t.name == "CAPEC").expect("CAPEC taxonomy");
    assert_eq!(capec_tax.version, "3.9");
    assert_eq!(capec_tax.guid.as_deref(), Some("747285a8-c2b6-455b-8d19-4a47bc3c0250"));
    assert_eq!(capec_tax.information_uri.as_deref(), Some("https://capec.mitre.org/data/definitions/"));

    let attack_tax = mappings.taxonomies.iter().find(|t| t.name == "ATT&CK").expect("ATT&CK taxonomy");
    assert_eq!(attack_tax.version, "v14");
    assert_eq!(attack_tax.guid.as_deref(), Some("3d640248-2e06-4b68-b7a4-8ec5e7f12e2e"));
    assert_eq!(attack_tax.information_uri.as_deref(), Some("https://attack.mitre.org/techniques/"));

    let atlas_tax = mappings.taxonomies.iter().find(|t| t.name == "ATLAS").expect("ATLAS taxonomy");
    assert_eq!(atlas_tax.version, "v4.0");
    assert_eq!(atlas_tax.guid.as_deref(), Some("9b87f431-7e82-411a-b62a-89a1843bcf20"));
    assert_eq!(atlas_tax.information_uri.as_deref(), Some("https://atlas.mitre.org/techniques/"));

    let cwe_094 = mappings.mappings.iter().find(|m| m.cwe_id == "CWE-094").expect("CWE-094 mapping");
    assert_eq!(cwe_094.atlas_technique_ids, vec!["AML.T0051"]);

    let cwe_502 = mappings.mappings.iter().find(|m| m.cwe_id == "CWE-502").expect("CWE-502 mapping");
    assert_eq!(cwe_502.atlas_technique_ids, vec!["AML.T0010"]);
}

#[test]
fn test_cwe_287_invariant_rule_loaded() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let cwe_287_invariants: Vec<_> = rules
        .invariant_rules
        .iter()
        .filter(|r| r.cwe_id == "CWE-287")
        .collect();
    assert!(!cwe_287_invariants.is_empty(), "CWE-287 invariant rule not found in RuleSet");
}

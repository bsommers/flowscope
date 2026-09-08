//! Rule-set loader (`contracts/detection-rule-schema.md`): reads every YAML file under a
//! directory (Phase 1: `rules/python/`, one file per CWE — see `tasks.md`'s parallelism note)
//! and enforces the schema's three load-time validations before a scan is allowed to run.

use std::fs;
use std::path::Path;

use super::model::{DetectionRule, Kind, RuleSet};

/// The Phase 1 rule scope (research.md #2) — a rule for any other CWE is a load error, not a
/// silently-ignored extra, since this boundary is deliberate (spec.md FR-012), not an
/// oversight.
pub const IN_SCOPE_CWES: &[&str] = &[
    "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094", "CWE-434", "CWE-502",
    "CWE-918",
];

#[derive(Debug)]
pub struct RuleLoadError {
    pub message: String,
}

impl std::fmt::Display for RuleLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

pub fn load_rules(dir: &Path) -> Result<RuleSet, RuleLoadError> {
    let entries = fs::read_dir(dir).map_err(|e| RuleLoadError {
        message: format!("reading {}: {e}", dir.display()),
    })?;

    let mut paths: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();
    // Deterministic load order (FR-007) — directory iteration order isn't guaranteed.
    paths.sort();

    let mut rules = Vec::new();
    for path in &paths {
        let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
            message: format!("reading {}: {e}", path.display()),
        })?;
        let file_rules: Vec<DetectionRule> =
            serde_yaml::from_str(&text).map_err(|e| RuleLoadError {
                message: format!("parsing {}: {e}", path.display()),
            })?;
        for rule in &file_rules {
            if !IN_SCOPE_CWES.contains(&rule.cwe_id.as_str()) {
                return Err(RuleLoadError {
                    message: format!(
                        "{}: rule declares out-of-scope cwe_id {} (Phase 1 scope: {:?})",
                        path.display(),
                        rule.cwe_id,
                        IN_SCOPE_CWES
                    ),
                });
            }
        }
        rules.extend(file_rules);
    }

    for cwe in IN_SCOPE_CWES {
        let has_source = rules
            .iter()
            .any(|r| r.cwe_id == *cwe && r.kind == Kind::Source);
        let has_sink = rules
            .iter()
            .any(|r| r.cwe_id == *cwe && r.kind == Kind::Sink);
        if !has_source {
            return Err(RuleLoadError {
                message: format!("{cwe}: no source rule defined"),
            });
        }
        if !has_sink {
            return Err(RuleLoadError {
                message: format!("{cwe}: no sink rule defined"),
            });
        }
    }

    Ok(RuleSet {
        rules,
        invariant_rules: Vec::new(),
        attack_mappings: None,
    })
}

pub fn load_invariant_rules(dir: &Path) -> Result<Vec<super::model::InvariantRule>, RuleLoadError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| RuleLoadError {
        message: format!("reading {}: {e}", dir.display()),
    })?;

    let mut paths: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();
    paths.sort();

    let mut invariant_rules = Vec::new();
    for path in &paths {
        let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
            message: format!("reading {}: {e}", path.display()),
        })?;
        let file_rules: Vec<super::model::InvariantRule> =
            serde_yaml::from_str(&text).map_err(|e| RuleLoadError {
                message: format!("parsing {}: {e}", path.display()),
            })?;
        invariant_rules.extend(file_rules);
    }
    Ok(invariant_rules)
}

pub fn load_attack_mappings(path: &Path) -> Result<super::model::AttackMappingFile, RuleLoadError> {
    let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
        message: format!("reading attack mapping file {}: {e}", path.display()),
    })?;
    serde_json::from_str(&text).map_err(|e| RuleLoadError {
        message: format!("parsing attack mapping file {}: {e}", path.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_attack_mappings_valid() {
        let temp_path = std::env::temp_dir().join(format!(
            "flowscope_test_attack_mapping_valid_{}.json",
            std::process::id()
        ));
        let content = r#"{
            "version": "mitre-test-v1",
            "taxonomies": [
                {
                    "name": "CAPEC",
                    "version": "3.9",
                    "organization": "MITRE"
                },
                {
                    "name": "ATT&CK",
                    "version": "v14",
                    "organization": "MITRE"
                }
            ],
            "mappings": [
                {
                    "cwe_id": "CWE-078",
                    "capec_id": "CAPEC-88",
                    "capec_name": "OS Command Injection",
                    "attack_technique_ids": ["T1059", "T1059.004"]
                }
            ]
        }"#;
        fs::write(&temp_path, content).unwrap();

        let mapping_file = load_attack_mappings(&temp_path).unwrap();
        let _ = fs::remove_file(&temp_path);

        assert_eq!(mapping_file.version, "mitre-test-v1");
        assert_eq!(mapping_file.taxonomies.len(), 2);
        assert_eq!(mapping_file.mappings.len(), 1);
        assert_eq!(mapping_file.mappings[0].cwe_id, "CWE-078");
        assert_eq!(mapping_file.mappings[0].capec_id, "CAPEC-88");
        assert_eq!(mapping_file.mappings[0].capec_name, "OS Command Injection");
        assert_eq!(
            mapping_file.mappings[0].attack_technique_ids,
            vec!["T1059", "T1059.004"]
        );
    }

    #[test]
    fn test_load_attack_mappings_invalid_json() {
        let temp_path = std::env::temp_dir().join(format!(
            "flowscope_test_attack_mapping_invalid_{}.json",
            std::process::id()
        ));
        fs::write(&temp_path, "not json").unwrap();

        let err = load_attack_mappings(&temp_path).unwrap_err();
        let _ = fs::remove_file(&temp_path);

        assert!(err.message.contains("parsing attack mapping file"));
    }

    #[test]
    fn test_load_attack_mappings_not_found() {
        let err = load_attack_mappings(Path::new("non_existent_file.json")).unwrap_err();
        assert!(err.message.contains("reading attack mapping file"));
    }

    #[test]
    fn test_load_invariant_rules_valid() {
        let temp_dir =
            std::env::temp_dir().join(format!("flowscope_test_invariants_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let rule_path = temp_dir.join("cwe-862.yaml");
        let content = r#"
- cwe_id: "CWE-862"
  description: "Sensitive operation without authorization"
  target_action:
    call: "Model.delete"
  required_guards:
    - decorator: "login_required"
    - dependency: "Depends"
    - call: "request.user.has_perm"
"#;
        fs::write(&rule_path, content).unwrap();

        let invariants = load_invariant_rules(&temp_dir).unwrap();
        let _ = fs::remove_dir_all(&temp_dir);

        assert_eq!(invariants.len(), 1);
        assert_eq!(invariants[0].cwe_id, "CWE-862");
        assert_eq!(invariants[0].required_guards.len(), 3);
    }
}

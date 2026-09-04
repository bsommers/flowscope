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

    Ok(RuleSet { rules })
}

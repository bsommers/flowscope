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
    "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-090", "CWE-094", "CWE-125",
    "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306", "CWE-327", "CWE-328", "CWE-352",
    "CWE-362", "CWE-416", "CWE-434", "CWE-476", "CWE-502", "CWE-601", "CWE-611", "CWE-787",
    "CWE-798", "CWE-862", "CWE-863", "CWE-918", "CWE-943",
];

const EMBEDDED_PYTHON_RULES: &[(&str, &str)] = &[
    (
        "cwe-020.yaml",
        include_str!("../../rules/python/cwe-020.yaml"),
    ),
    (
        "cwe-022.yaml",
        include_str!("../../rules/python/cwe-022.yaml"),
    ),
    (
        "cwe-078.yaml",
        include_str!("../../rules/python/cwe-078.yaml"),
    ),
    (
        "cwe-079.yaml",
        include_str!("../../rules/python/cwe-079.yaml"),
    ),
    (
        "cwe-089.yaml",
        include_str!("../../rules/python/cwe-089.yaml"),
    ),
    (
        "cwe-094.yaml",
        include_str!("../../rules/python/cwe-094.yaml"),
    ),
    (
        "cwe-434.yaml",
        include_str!("../../rules/python/cwe-434.yaml"),
    ),
    (
        "cwe-502.yaml",
        include_str!("../../rules/python/cwe-502.yaml"),
    ),
    (
        "cwe-918.yaml",
        include_str!("../../rules/python/cwe-918.yaml"),
    ),
    (
        "django.yaml",
        include_str!("../../rules/python/django.yaml"),
    ),
    (
        "fastapi.yaml",
        include_str!("../../rules/python/fastapi.yaml"),
    ),
    ("flask.yaml", include_str!("../../rules/python/flask.yaml")),
    ("ldap.yaml", include_str!("../../rules/python/ldap.yaml")),
    ("nosql.yaml", include_str!("../../rules/python/nosql.yaml")),
    (
        "sqlalchemy.yaml",
        include_str!("../../rules/python/sqlalchemy.yaml"),
    ),
    (
        "templates.yaml",
        include_str!("../../rules/python/templates.yaml"),
    ),
    ("xxe.yaml", include_str!("../../rules/python/xxe.yaml")),
];

const EMBEDDED_JAVASCRIPT_RULES: &[(&str, &str)] = &[
    (
        "cwe-020.yaml",
        include_str!("../../rules/javascript/cwe-020.yaml"),
    ),
    (
        "cwe-022.yaml",
        include_str!("../../rules/javascript/cwe-022.yaml"),
    ),
    (
        "cwe-078.yaml",
        include_str!("../../rules/javascript/cwe-078.yaml"),
    ),
    (
        "cwe-079.yaml",
        include_str!("../../rules/javascript/cwe-079.yaml"),
    ),
    (
        "cwe-089.yaml",
        include_str!("../../rules/javascript/cwe-089.yaml"),
    ),
    (
        "cwe-094.yaml",
        include_str!("../../rules/javascript/cwe-094.yaml"),
    ),
    (
        "cwe-434.yaml",
        include_str!("../../rules/javascript/cwe-434.yaml"),
    ),
    (
        "cwe-502.yaml",
        include_str!("../../rules/javascript/cwe-502.yaml"),
    ),
    (
        "cwe-918.yaml",
        include_str!("../../rules/javascript/cwe-918.yaml"),
    ),
    (
        "express.yaml",
        include_str!("../../rules/javascript/express.yaml"),
    ),
    (
        "fastify_koa.yaml",
        include_str!("../../rules/javascript/fastify_koa.yaml"),
    ),
    (
        "nextjs.yaml",
        include_str!("../../rules/javascript/nextjs.yaml"),
    ),
    (
        "nosql.yaml",
        include_str!("../../rules/javascript/nosql.yaml"),
    ),
    (
        "templates.yaml",
        include_str!("../../rules/javascript/templates.yaml"),
    ),
];

const EMBEDDED_GO_RULES: &[(&str, &str)] = &[
    ("cwe-020.yaml", include_str!("../../rules/go/cwe-020.yaml")),
    ("cwe-022.yaml", include_str!("../../rules/go/cwe-022.yaml")),
    ("cwe-078.yaml", include_str!("../../rules/go/cwe-078.yaml")),
    ("cwe-079.yaml", include_str!("../../rules/go/cwe-079.yaml")),
    ("cwe-089.yaml", include_str!("../../rules/go/cwe-089.yaml")),
    ("cwe-094.yaml", include_str!("../../rules/go/cwe-094.yaml")),
    ("cwe-434.yaml", include_str!("../../rules/go/cwe-434.yaml")),
    ("cwe-502.yaml", include_str!("../../rules/go/cwe-502.yaml")),
    ("cwe-918.yaml", include_str!("../../rules/go/cwe-918.yaml")),
    ("cwe-601.yaml", include_str!("../../rules/go/cwe-601.yaml")),
    (
        "fiber_echo.yaml",
        include_str!("../../rules/go/fiber_echo.yaml"),
    ),
    (
        "frameworks.yaml",
        include_str!("../../rules/go/frameworks.yaml"),
    ),
    ("gin.yaml", include_str!("../../rules/go/gin.yaml")),
    ("nethttp.yaml", include_str!("../../rules/go/nethttp.yaml")),
];

const EMBEDDED_INVARIANT_RULES: &[(&str, &str)] = &[
    (
        "cwe-287.yaml",
        include_str!("../../rules/invariants/cwe-287.yaml"),
    ),
    (
        "cwe-327.yaml",
        include_str!("../../rules/invariants/cwe-327.yaml"),
    ),
    (
        "cwe-352.yaml",
        include_str!("../../rules/invariants/cwe-352.yaml"),
    ),
    (
        "cwe-798.yaml",
        include_str!("../../rules/invariants/cwe-798.yaml"),
    ),
    (
        "cwe-862.yaml",
        include_str!("../../rules/invariants/cwe-862.yaml"),
    ),
];

const EMBEDDED_MITRE_JSON: &str = include_str!("../../rules/mappings/mitre.json");

#[derive(Debug)]
pub struct RuleLoadError {
    pub message: String,
}

impl std::fmt::Display for RuleLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl RuleLoadError {
    pub fn is_unreviewed(&self) -> bool {
        self.message.starts_with("unreviewed mined spec:")
    }
}

/// Comment marker written on LLM-mined specs. The loader skips a file that
/// still has it. Removing the marker is the human review step.
pub const MINED_UNREVIEWED_MARKER: &str = "flowscope-mined-unreviewed: true";

pub fn is_unreviewed_mined_spec(text: &str) -> bool {
    text.lines()
        .take(32)
        .any(|line| line.contains(MINED_UNREVIEWED_MARKER))
}

pub fn load_embedded_attack_mappings() -> Result<super::model::AttackMappingFile, RuleLoadError> {
    serde_json::from_str(EMBEDDED_MITRE_JSON).map_err(|e| RuleLoadError {
        message: format!("parsing embedded attack mapping file: {e}"),
    })
}

pub fn load_embedded_invariant_rules() -> Result<Vec<super::model::InvariantRule>, RuleLoadError> {
    let mut invariant_rules = Vec::new();
    for (file_name, text) in EMBEDDED_INVARIANT_RULES {
        let file_rules: Vec<super::model::InvariantRule> =
            serde_yaml::from_str(text).map_err(|e| RuleLoadError {
                message: format!("parsing embedded invariant rule {file_name}: {e}"),
            })?;
        invariant_rules.extend(file_rules);
    }
    Ok(invariant_rules)
}

fn parse_and_validate_embedded_packs(
    packs: &[(&str, &[(&str, &str)])],
) -> Result<RuleSet, RuleLoadError> {
    let mut rules = Vec::new();
    for (subdir, files) in packs {
        for (file_name, text) in *files {
            let virtual_path = format!("embedded://rules/{subdir}/{file_name}");
            let file_rules: Vec<DetectionRule> =
                serde_yaml::from_str(text).map_err(|e| RuleLoadError {
                    message: format!("parsing {virtual_path}: {e}"),
                })?;
            for rule in &file_rules {
                if !IN_SCOPE_CWES.contains(&rule.cwe_id.as_str())
                    && !super::schema::is_valid_cwe_id(&rule.cwe_id)
                {
                    return Err(RuleLoadError {
                        message: format!(
                            "{virtual_path}: rule declares invalid or out-of-scope cwe_id {} (scope: {:?})",
                            rule.cwe_id, IN_SCOPE_CWES
                        ),
                    });
                }
            }
            rules.extend(file_rules);
        }
    }

    let present_cwes: std::collections::BTreeSet<_> =
        rules.iter().map(|r| r.cwe_id.as_str()).collect();
    for cwe in present_cwes {
        let has_source = rules
            .iter()
            .any(|r| r.cwe_id == cwe && r.kind == Kind::Source);
        let has_sink = rules
            .iter()
            .any(|r| r.cwe_id == cwe && r.kind == Kind::Sink);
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

    let attack_mappings = load_embedded_attack_mappings().ok();
    let invariant_rules = load_embedded_invariant_rules().unwrap_or_default();

    Ok(RuleSet {
        rules,
        invariant_rules,
        attack_mappings,
        ..Default::default()
    })
}

pub fn load_embedded_rules_for_subdir(subdir: &str) -> Result<RuleSet, RuleLoadError> {
    match subdir {
        "python" => parse_and_validate_embedded_packs(&[("python", EMBEDDED_PYTHON_RULES)]),
        "javascript" => {
            parse_and_validate_embedded_packs(&[("javascript", EMBEDDED_JAVASCRIPT_RULES)])
        }
        "go" | "golang" => parse_and_validate_embedded_packs(&[("go", EMBEDDED_GO_RULES)]),
        other => Err(RuleLoadError {
            message: format!("unknown embedded rules subdirectory: {other}"),
        }),
    }
}

pub fn load_embedded_rules() -> Result<RuleSet, RuleLoadError> {
    parse_and_validate_embedded_packs(&[
        ("go", EMBEDDED_GO_RULES),
        ("javascript", EMBEDDED_JAVASCRIPT_RULES),
        ("python", EMBEDDED_PYTHON_RULES),
    ])
}

fn relative_normal_components(path: &Path) -> Option<Vec<&str>> {
    let mut comps = Vec::new();
    for c in path.components() {
        match c {
            std::path::Component::Normal(s) => comps.push(s.to_str()?),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(comps)
}

fn default_embedded_subdir_for_path(dir: &Path) -> Option<Option<&'static str>> {
    let comps = relative_normal_components(dir)?;
    match comps.as_slice() {
        ["rules", "python"] => Some(Some("python")),
        ["rules", "javascript"] => Some(Some("javascript")),
        ["rules", "go"] | ["rules", "golang"] => Some(Some("go")),
        ["rules"] => Some(None),
        _ => None,
    }
}

pub(crate) fn is_default_mappings_path(path: &Path) -> bool {
    matches!(
        relative_normal_components(path).as_deref(),
        Some(["rules", "mappings", "mitre.json"])
    )
}

pub(crate) fn is_default_invariants_path(dir: &Path) -> bool {
    matches!(
        relative_normal_components(dir).as_deref(),
        Some(["rules", "invariants"])
    )
}

pub fn load_rules(dir: &Path) -> Result<RuleSet, RuleLoadError> {
    if !dir.exists() {
        match default_embedded_subdir_for_path(dir) {
            Some(None) => return load_embedded_rules(),
            Some(Some(subdir)) => return load_embedded_rules_for_subdir(subdir),
            None => {}
        }
    }

    let entries = fs::read_dir(dir).map_err(|e| RuleLoadError {
        message: format!("reading {}: {e}", dir.display()),
    })?;

    let mut paths: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();

    // If dir has no yaml files directly, look into language subdirectories (python, javascript, go)
    if paths.is_empty() {
        for lang in &["python", "javascript", "go"] {
            let lang_dir = dir.join(lang);
            if lang_dir.is_dir()
                && let Ok(lang_entries) = fs::read_dir(&lang_dir)
            {
                paths.extend(
                    lang_entries
                        .filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml")),
                );
            }
        }
    }
    // Deterministic load order (FR-007) — directory iteration order isn't guaranteed.
    paths.sort();

    let mut rules = Vec::new();
    for path in &paths {
        let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
            message: format!("reading {}: {e}", path.display()),
        })?;
        if is_unreviewed_mined_spec(&text) {
            continue;
        }
        let file_rules: Vec<DetectionRule> =
            serde_yaml::from_str(&text).map_err(|e| RuleLoadError {
                message: format!("parsing {}: {e}", path.display()),
            })?;
        for rule in &file_rules {
            if !IN_SCOPE_CWES.contains(&rule.cwe_id.as_str())
                && !super::schema::is_valid_cwe_id(&rule.cwe_id)
            {
                return Err(RuleLoadError {
                    message: format!(
                        "{}: rule declares invalid or out-of-scope cwe_id {} (scope: {:?})",
                        path.display(),
                        rule.cwe_id,
                        IN_SCOPE_CWES
                    ),
                });
            }
        }
        rules.extend(file_rules);
    }

    let present_cwes: std::collections::BTreeSet<_> =
        rules.iter().map(|r| r.cwe_id.as_str()).collect();
    for cwe in present_cwes {
        let has_source = rules
            .iter()
            .any(|r| r.cwe_id == cwe && r.kind == Kind::Source);
        let has_sink = rules
            .iter()
            .any(|r| r.cwe_id == cwe && r.kind == Kind::Sink);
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

    let mappings_candidate1 = dir.join("mappings/mitre.json");
    let mappings_candidate2 = dir.join("../mappings/mitre.json");
    let attack_mappings = if mappings_candidate1.exists() {
        load_attack_mappings(&mappings_candidate1).ok()
    } else if mappings_candidate2.exists() {
        load_attack_mappings(&mappings_candidate2).ok()
    } else {
        load_embedded_attack_mappings().ok()
    };

    let invariants_candidate1 = dir.join("invariants");
    let invariants_candidate2 = dir.join("../invariants");
    let invariant_rules = if invariants_candidate1.is_dir() {
        load_invariant_rules(&invariants_candidate1).unwrap_or_default()
    } else if invariants_candidate2.is_dir() {
        load_invariant_rules(&invariants_candidate2).unwrap_or_default()
    } else {
        load_embedded_invariant_rules().unwrap_or_default()
    };

    Ok(RuleSet {
        rules,
        invariant_rules,
        attack_mappings,
        ..Default::default()
    })
}

pub fn load_invariant_rules(dir: &Path) -> Result<Vec<super::model::InvariantRule>, RuleLoadError> {
    if !dir.exists() && is_default_invariants_path(dir) {
        return load_embedded_invariant_rules();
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
    if !path.exists() && is_default_mappings_path(path) {
        return load_embedded_attack_mappings();
    }
    let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
        message: format!("reading attack mapping file {}: {e}", path.display()),
    })?;
    serde_json::from_str(&text).map_err(|e| RuleLoadError {
        message: format!("parsing attack mapping file {}: {e}", path.display()),
    })
}

pub fn load_cwe_attack_mappings(
    path: &Path,
) -> Result<super::model::AttackMappingFile, RuleLoadError> {
    load_attack_mappings(path)
}

/// Loads and validates a single framework model YAML file (Phase 8, `specs/014-declarative-framework-schema`).
pub fn load_framework_model_file(path: &Path) -> Result<super::model::LoadedModel, RuleLoadError> {
    let text = fs::read_to_string(path).map_err(|e| RuleLoadError {
        message: format!("reading {}: {e}", path.display()),
    })?;
    if is_unreviewed_mined_spec(&text) {
        return Err(RuleLoadError {
            message: format!(
                "unreviewed mined spec: {} still has `{MINED_UNREVIEWED_MARKER}`; review it and remove that marker before committing it to a rule pack",
                path.display()
            ),
        });
    }
    let parsed = super::schema::validate_model_file(path).map_err(|e| RuleLoadError {
        message: format!("validating model {}: {e}", path.display()),
    })?;

    let fallback_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed_model");

    let model = parsed.into_framework_model(fallback_name);
    Ok(super::model::LoadedModel {
        source_path: path.to_path_buf(),
        model,
    })
}

/// Discovers user/project model YAML files in `.flowscope/models`, custom directories, and explicit files.
pub fn discover_model_files(
    package_roots: &[std::path::PathBuf],
    custom_dirs: &[std::path::PathBuf],
    custom_files: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    use std::collections::BTreeSet;
    let mut discovered = BTreeSet::new();

    // 1. Check .flowscope/models in current working directory
    if let Ok(cwd) = std::env::current_dir() {
        let local_models = cwd.join(".flowscope").join("models");
        collect_yaml_files_into(&local_models, &mut discovered);
    }

    // 2. Check .flowscope/models in all package roots
    for root in package_roots {
        let local_models = root.join(".flowscope").join("models");
        collect_yaml_files_into(&local_models, &mut discovered);
    }

    // 3. Check custom directories
    for dir in custom_dirs {
        collect_yaml_files_into(dir, &mut discovered);
    }

    // 4. Add explicit custom files
    for file in custom_files {
        if file.exists() {
            discovered.insert(file.clone());
        }
    }

    discovered.into_iter().collect()
}

fn collect_yaml_files_into(dir: &Path, out: &mut std::collections::BTreeSet<std::path::PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files_into(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml" || e == "yml") {
            out.insert(path);
        }
    }
}

/// Discovers, validates, and loads all active framework model packs.
/// Built-in Go and JavaScript/TypeScript packs are always loaded from compile-time embedded
/// definitions so behavior is completely independent of the current working directory.
pub fn discover_and_load_models(
    package_roots: &[std::path::PathBuf],
    custom_dirs: &[std::path::PathBuf],
    custom_files: &[std::path::PathBuf],
) -> Result<Vec<super::model::LoadedModel>, RuleLoadError> {
    let mut loaded = Vec::new();

    for (subdir, embedded_pack) in [
        ("rules/go", EMBEDDED_GO_RULES),
        ("rules/javascript", EMBEDDED_JAVASCRIPT_RULES),
    ] {
        for (file_name, content) in embedded_pack {
            let virtual_path = Path::new(subdir).join(file_name);
            let parsed = super::schema::parse_and_validate_str(content, Some(&virtual_path))
                .map_err(|e| RuleLoadError {
                    message: format!("validating embedded model {}: {e}", virtual_path.display()),
                })?;
            let fallback_name = virtual_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unnamed_model");
            let model = parsed.into_framework_model(fallback_name);
            loaded.push(super::model::LoadedModel {
                source_path: virtual_path,
                model,
            });
        }
    }

    let files = discover_model_files(package_roots, custom_dirs, custom_files);
    for file in files {
        match load_framework_model_file(&file) {
            Ok(model) => loaded.push(model),
            Err(error)
                if error.is_unreviewed()
                    && !custom_files.iter().any(|explicit| explicit == &file) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(loaded)
}

/// Merges dynamic models into an active engine `RuleSet`.
pub fn merge_models_into_ruleset(ruleset: &mut RuleSet, models: Vec<super::model::LoadedModel>) {
    for loaded in models {
        for rule in &loaded.model.rules {
            if !ruleset.rules.contains(rule) {
                ruleset.rules.push(rule.clone());
            }
        }
        for invariant in &loaded.model.invariants {
            if !ruleset.invariant_rules.contains(invariant) {
                ruleset.invariant_rules.push(invariant.clone());
            }
        }
        if let Some(tq) = &loaded.model.task_queues {
            for dm in &tq.dispatch_methods {
                if !ruleset.custom_dispatch_methods.contains(dm) {
                    ruleset.custom_dispatch_methods.push(dm.clone());
                }
            }
            for qm in &tq.queue_methods {
                if !ruleset.custom_queue_methods.contains(qm) {
                    ruleset.custom_queue_methods.push(qm.clone());
                }
            }
        }
        ruleset.loaded_models.push(loaded);
    }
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

    #[test]
    fn test_load_embedded_rules_and_subdirs() {
        let embedded_all = load_embedded_rules().expect("embedded polyglot rules should load");
        assert!(!embedded_all.rules.is_empty());
        assert!(!embedded_all.invariant_rules.is_empty());
        assert!(embedded_all.attack_mappings.is_some());

        let disk_all = load_rules(Path::new("rules")).expect("disk polyglot rules should load");
        assert_eq!(embedded_all.rules.len(), disk_all.rules.len());
        assert_eq!(
            embedded_all.invariant_rules.len(),
            disk_all.invariant_rules.len()
        );

        let py_emb = load_embedded_rules_for_subdir("python").expect("embedded python rules");
        let py_disk = load_rules(Path::new("rules/python")).expect("disk python rules");
        assert_eq!(py_emb.rules.len(), py_disk.rules.len());

        let js_emb =
            load_embedded_rules_for_subdir("javascript").expect("embedded javascript rules");
        let js_disk = load_rules(Path::new("rules/javascript")).expect("disk javascript rules");
        assert_eq!(js_emb.rules.len(), js_disk.rules.len());

        let go_emb = load_embedded_rules_for_subdir("go").expect("embedded go rules");
        let golang_emb = load_embedded_rules_for_subdir("golang").expect("embedded golang rules");
        let go_disk = load_rules(Path::new("rules/go")).expect("disk go rules");
        assert_eq!(go_emb.rules.len(), go_disk.rules.len());
        assert_eq!(golang_emb.rules.len(), go_disk.rules.len());

        assert!(load_embedded_rules_for_subdir("unknown_lang").is_err());
    }

    #[test]
    fn test_load_rules_fallback_and_typo_rejection() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let root = temp_dir.path();

        // Default relative path `rules/golang` does not exist on disk (the directory is `rules/go`),
        // so it must seamlessly fall back to the compile-time embedded Go rules.
        assert!(!Path::new("rules/golang").exists());
        let fallback_go =
            load_rules(Path::new("rules/golang")).expect("fallback to embedded golang rules");
        assert!(!fallback_go.rules.is_empty());

        // Non-default or typo paths (even if ending in `rules`, `mappings/mitre.json`, or `invariants`)
        // must fail with an explicit error instead of silently loading embedded packs.
        assert!(load_rules(&root.join("rules")).is_err());
        assert!(load_rules(&root.join("rules/python")).is_err());
        assert!(load_rules(Path::new("rules_typo")).is_err());
        assert!(load_cwe_attack_mappings(&root.join("rules/mappings/mitre.json")).is_err());
        assert!(load_invariant_rules(&root.join("rules/invariants")).is_err());
        assert!(load_rules(&root.join("custom_missing_rules")).is_err());
    }
}

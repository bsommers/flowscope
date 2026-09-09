//! `ScanRun` -> SARIF v2.1.0 JSON (FR-005, FR-006). `tool.driver.rules[]` is derived
//! dynamically from whatever `DetectionRule`s were actually loaded (not a hardcoded list of 9)
//! so it never drifts from the rule set actually in effect for a given run.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::engine::ScanRun;
use crate::engine::naming;
use crate::rules::{Kind, RuleSet};

use super::model::{
    ArtifactLocation, CodeFlow, Driver, Invocation, Location, Message, Notification,
    NotificationDescriptor, PhysicalLocation, Region, ReportingDescriptor,
    ReportingDescriptorReference, Run, SarifDocument, SarifResult, Taxonomy, ThreadFlow,
    ThreadFlowLocation, Tool, ToolComponentReference,
};

/// Fixed, documented `descriptor.id` for a coverage-gap notification
/// (`contracts/coverage-gap-output.md`) — distinguishes it from Phase 1's own parse-error
/// notifications and from a `result` without string-matching `message.text`.
const COVERAGE_GAP_DESCRIPTOR_ID: &str = "flowscope/coverage-gap";

pub fn to_sarif(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> SarifDocument {
    let mut driver_rules: BTreeMap<&str, ReportingDescriptor> = BTreeMap::new();
    for rule in rules.rules.iter().filter(|r| r.kind == Kind::Sink) {
        driver_rules
            .entry(rule.cwe_id.as_str())
            .or_insert_with(|| ReportingDescriptor {
                id: rule.cwe_id.clone(),
                name: rule.cwe_id.to_lowercase(),
                short_description: Message {
                    text: rule.description.clone(),
                },
            });
    }

    let supported_taxonomies = if let Some(ref mappings) = rules.attack_mappings {
        mappings
            .taxonomies
            .iter()
            .map(|t| ToolComponentReference {
                name: t.name.clone(),
                index: None,
                guid: t.guid.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };

    let taxonomies = if let Some(ref mappings) = rules.attack_mappings {
        mappings
            .taxonomies
            .iter()
            .map(|t| Taxonomy {
                name: t.name.clone(),
                version: t.version.clone(),
                organization: t.organization.clone(),
                guid: t.guid.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut results: Vec<SarifResult> = Vec::new();
    let mut index_by_key: HashMap<(String, String, usize, String), usize> = HashMap::new();
    for finding in &run.findings {
        let sink_step = finding.code_flow.last();
        let uri = sink_step
            .map(|s| s.file.display().to_string())
            .unwrap_or_else(|| finding.file.display().to_string());
        let sink_line = sink_step.map(|s| s.line).unwrap_or(1);
        let key = (
            finding.cwe_id.clone(),
            uri.clone(),
            sink_line,
            finding.function.clone(),
        );

        let new_res = finding_to_result(finding, rules, roots);
        if let Some(&idx) = index_by_key.get(&key) {
            let existing = &mut results[idx];
            for cf in new_res.code_flows {
                if !existing
                    .code_flows
                    .iter()
                    .any(|ecf| code_flow_equals(ecf, &cf))
                {
                    existing.code_flows.push(cf);
                }
            }
        } else {
            let idx = results.len();
            index_by_key.insert(key, idx);
            results.push(new_res);
        }
    }

    let mut notifications: Vec<Notification> = run
        .errors
        .iter()
        .map(|e| Notification {
            descriptor: None,
            level: "error".to_string(),
            message: Message {
                text: e.reason.clone(),
            },
            locations: vec![Location {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation {
                        uri: e.file.display().to_string(),
                    },
                    region: Region { start_line: 1 },
                },
            }],
        })
        .collect();
    notifications.extend(run.coverage_gaps.iter().map(|g| Notification {
        descriptor: Some(NotificationDescriptor {
            id: COVERAGE_GAP_DESCRIPTOR_ID.to_string(),
        }),
        level: "warning".to_string(),
        message: Message {
            text: format!(
                "Same-file summary computation for '{}' did not complete: {}. Cross-function \
                 findings involving this function may be incomplete.",
                g.function, g.reason
            ),
        },
        locations: vec![Location {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: g.file.display().to_string(),
                },
                region: Region { start_line: g.line },
            },
        }],
    }));

    let invocations = vec![Invocation {
        execution_successful: true,
        tool_execution_notifications: notifications,
    }];

    SarifDocument {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
            .to_string(),
        version: "2.1.0".to_string(),
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "flowscope".to_string(),
                    version: run.tool_version.clone(),
                    rules: driver_rules.into_values().collect(),
                    supported_taxonomies,
                },
            },
            taxonomies,
            results,
            invocations,
        }],
    }
}

fn finding_to_result(
    finding: &crate::engine::Finding,
    rules: &RuleSet,
    roots: &[PathBuf],
) -> SarifResult {
    let sink_step = finding.code_flow.last();
    let uri = sink_step
        .map(|s| s.file.display().to_string())
        .unwrap_or_else(|| finding.file.display().to_string());
    let sink_line = sink_step.map(|s| s.line).unwrap_or(1);

    let thread_flow_locations = finding
        .code_flow
        .iter()
        .map(|step| ThreadFlowLocation {
            location: Location {
                physical_location: PhysicalLocation {
                    // Phase 3 (specs/005-cross-file-interprocedural-taint,
                    // contracts/cli-interface-addendum.md): each step's own `uri` — not
                    // uniformly the finding's top-level file — since a cross-file path's steps
                    // can span more than one file. Single-file findings (Phase 1/2) are
                    // unaffected: every step there already carries the same file.
                    artifact_location: ArtifactLocation {
                        uri: step.file.display().to_string(),
                    },
                    region: Region {
                        start_line: step.line,
                    },
                },
            },
            message: Message {
                // Phase 2 (specs/004-intrafile-function-summaries, FR-009) embeds which function
                // each step occurred in; Phase 3 additionally embeds which file
                // (contracts/cli-interface-addendum.md) — both reuse a field slot that was
                // always present, so their *value* is unchanged for a same-file/single-file
                // finding, preserving Phase 1/2's exact message text in that case. Phase 4
                // (specs/007-cross-module-interprocedural-taint, data-model.md's `CodeFlowStep`
                // extension) adds a genuinely new clause instead — the package a step belongs
                // to — so it is only ever appended when more than one Package Root took part in
                // this scan (`roots.len() > 1`); a single-root scan (every Phase 1-3 invocation,
                // and Phase 4's own single-package case, FR-014/SC-006) keeps byte-identical
                // message text to Phase 3's own output.
                text: if roots.len() > 1 {
                    format!(
                        "{} (in function '{}', file '{}', package '{}')",
                        step.message,
                        step.function,
                        step.file.display(),
                        package_label(&step.file, roots),
                    )
                } else {
                    format!(
                        "{} (in function '{}', file '{}')",
                        step.message,
                        step.function,
                        step.file.display()
                    )
                },
            },
        })
        .collect();

    let mut taxa = Vec::new();
    for mapping in rules.attack_mappings_for(&finding.cwe_id) {
        taxa.push(ReportingDescriptorReference {
            id: mapping.capec_id.clone(),
            tool_component: ToolComponentReference {
                name: "CAPEC".to_string(),
                index: None,
                guid: None,
            },
        });
        for tech_id in &mapping.attack_technique_ids {
            taxa.push(ReportingDescriptorReference {
                id: tech_id.clone(),
                tool_component: ToolComponentReference {
                    name: "ATT&CK".to_string(),
                    index: None,
                    guid: None,
                },
            });
        }
    }

    SarifResult {
        rule_id: finding.cwe_id.clone(),
        level: finding.level.to_string(),
        message: Message {
            text: format!("{} (in function '{}')", finding.message, finding.function),
        },
        locations: vec![Location {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation { uri: uri.clone() },
                region: Region {
                    start_line: sink_line,
                },
            },
        }],
        taxa,
        code_flows: vec![CodeFlow {
            thread_flows: vec![ThreadFlow {
                locations: thread_flow_locations,
            }],
        }],
    }
}

fn code_flow_equals(a: &CodeFlow, b: &CodeFlow) -> bool {
    if a.thread_flows.len() != b.thread_flows.len() {
        return false;
    }
    for (tf_a, tf_b) in a.thread_flows.iter().zip(b.thread_flows.iter()) {
        if tf_a.locations.len() != tf_b.locations.len() {
            return false;
        }
        for (loc_a, loc_b) in tf_a.locations.iter().zip(tf_b.locations.iter()) {
            if loc_a.location.physical_location.artifact_location.uri
                != loc_b.location.physical_location.artifact_location.uri
                || loc_a.location.physical_location.region.start_line
                    != loc_b.location.physical_location.region.start_line
                || loc_a.message.text != loc_b.message.text
            {
                return false;
            }
        }
    }
    true
}

/// The owning Package Root's own given path for `file` (Phase 4, research.md #6;
/// `data-model.md`'s `CodeFlowStep.package`) — the only honest, always-available identifier,
/// since flowscope never parses a distribution's own name from `pyproject.toml`/`setup.py`
/// (research.md #1). Falls back to `file`'s own display form in the (practically unreachable,
/// since every scanned file's path is always a descendant of one of the roots it was scanned
/// from) case no root matches — never panics on a display-only code path.
fn package_label(file: &Path, roots: &[PathBuf]) -> String {
    naming::owning_root(file, roots)
        .map(|root| root.display().to_string())
        .unwrap_or_else(|| file.display().to_string())
}

pub fn to_json_string(doc: &SarifDocument) -> serde_json::Result<String> {
    serde_json::to_string_pretty(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Finding;
    use crate::rules::{AttackMappingFile, CweAttackMapping, TaxonomyDefinition};

    #[test]
    fn test_sarif_taxa_included_when_mapped() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-078".to_string(),
                message: "os.system executes untrusted shell command".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![],
                level: "error",
            }],
            ..Default::default()
        };

        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![],
            attack_mappings: Some(AttackMappingFile {
                version: "mitre-v1".to_string(),
                taxonomies: vec![
                    TaxonomyDefinition {
                        name: "CAPEC".to_string(),
                        version: "3.9".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("a405527a-8f83-4a1e-8488-ea187c336592".to_string()),
                    },
                    TaxonomyDefinition {
                        name: "ATT&CK".to_string(),
                        version: "v14".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("443c7b74-2790-4823-95fa-b677114dc89e".to_string()),
                    },
                ],
                mappings: vec![CweAttackMapping {
                    cwe_id: "CWE-078".to_string(),
                    capec_id: "CAPEC-88".to_string(),
                    capec_name: "OS Command Injection".to_string(),
                    attack_technique_ids: vec!["T1059".to_string(), "T1059.004".to_string()],
                }],
            }),
            ..Default::default()
        };

        let doc = to_sarif(&run, &rules, &[]);
        assert_eq!(doc.runs.len(), 1);
        let run_doc = &doc.runs[0];
        assert_eq!(run_doc.tool.driver.supported_taxonomies.len(), 2);
        assert_eq!(run_doc.tool.driver.supported_taxonomies[0].name, "CAPEC");
        assert_eq!(run_doc.tool.driver.supported_taxonomies[1].name, "ATT&CK");
        assert_eq!(run_doc.taxonomies.len(), 2);
        assert_eq!(run_doc.taxonomies[0].name, "CAPEC");
        assert_eq!(run_doc.taxonomies[0].version, "3.9");
        assert_eq!(run_doc.taxonomies[1].name, "ATT&CK");
        assert_eq!(run_doc.taxonomies[1].version, "v14");

        assert_eq!(run_doc.results.len(), 1);
        let res = &run_doc.results[0];
        assert_eq!(res.taxa.len(), 3);
        assert_eq!(res.taxa[0].id, "CAPEC-88");
        assert_eq!(res.taxa[0].tool_component.name, "CAPEC");
        assert_eq!(res.taxa[1].id, "T1059");
        assert_eq!(res.taxa[1].tool_component.name, "ATT&CK");
        assert_eq!(res.taxa[2].id, "T1059.004");
        assert_eq!(res.taxa[2].tool_component.name, "ATT&CK");

        let json = to_json_string(&doc).unwrap();
        assert!(json.contains(r#""supportedTaxonomies""#));
        assert!(json.contains(r#""taxonomies""#));
        assert!(json.contains(r#""taxa""#));
    }

    #[test]
    fn test_sarif_taxa_omitted_when_unmapped() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-999".to_string(),
                message: "unmapped issue".to_string(),
                file: PathBuf::from("entry.py"),
                function: "entry".to_string(),
                code_flow: vec![],
                level: "error",
            }],
            ..Default::default()
        };

        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![],
            attack_mappings: Some(AttackMappingFile {
                version: "mitre-v1".to_string(),
                taxonomies: vec![],
                mappings: vec![],
            }),
            ..Default::default()
        };

        let doc = to_sarif(&run, &rules, &[]);
        let run_doc = &doc.runs[0];
        assert!(run_doc.results[0].taxa.is_empty());

        let json = to_json_string(&doc).unwrap();
        assert!(!json.contains(r#""taxa""#));
        assert!(!json.contains(r#""supportedTaxonomies""#));
        assert!(!json.contains(r#""taxonomies""#));
    }
}

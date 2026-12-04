//! `ScanRun` -> SARIF v2.1.0 JSON (FR-005, FR-006). `tool.driver.rules[]` is derived
//! dynamically from whatever `DetectionRule`s were actually loaded (not a hardcoded list of 9)
//! so it never drifts from the rule set actually in effect for a given run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::engine::ScanRun;
use crate::engine::naming;
use crate::rules::{Kind, RuleSet};

use super::model::{
    ArtifactLocation, CodeFlow, Driver, Invocation, Location, Message, Notification,
    NotificationDescriptor, PhysicalLocation, Region, ReportingDescriptor,
    ReportingDescriptorProperties, ReportingDescriptorReference,
    ReportingDescriptorRelationship, Run, SarifDocument, SarifResult, Taxonomy, ThreadFlow,
    ThreadFlowLocation, Tool, ToolComponentReference, VersionControlDetails,
};

/// Fixed, documented `descriptor.id` for a coverage-gap notification
/// (`contracts/coverage-gap-output.md`) — distinguishes it from Phase 1's own parse-error
/// notifications and from a `result` without string-matching `message.text`.
const COVERAGE_GAP_DESCRIPTOR_ID: &str = "flowscope/coverage-gap";

pub fn to_sarif(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> SarifDocument {
    let mut driver_rules: BTreeMap<String, ReportingDescriptor> = BTreeMap::new();
    for rule in rules.rules.iter().filter(|r| r.kind == Kind::Sink || r.kind == Kind::Invariant) {
        driver_rules
            .entry(rule.cwe_id.clone())
            .or_insert_with(|| build_reporting_descriptor(&rule.cwe_id, &rule.description, rules));
    }
    for inv in &rules.invariant_rules {
        driver_rules
            .entry(inv.cwe_id.clone())
            .or_insert_with(|| build_reporting_descriptor(&inv.cwe_id, &inv.description, rules));
    }

    let supported_taxonomies = if let Some(ref mappings) = rules.attack_mappings {
        mappings
            .taxonomies
            .iter()
            .enumerate()
            .map(|(i, t)| ToolComponentReference {
                name: t.name.clone(),
                index: Some(i),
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

    let is_git_scan = run.git_provenance.is_some();

    let results: Vec<SarifResult> = run
        .findings
        .iter()
        .map(|f| finding_to_result(f, rules, roots, is_git_scan))
        .collect();

    let mut notifications: Vec<Notification> = run
        .errors
        .iter()
        .map(|e| {
            let file_uri = if is_git_scan {
                roots
                    .iter()
                    .find_map(|r| e.file.strip_prefix(r).ok())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| e.file.display().to_string())
            } else {
                e.file.display().to_string()
            };
            Notification {
                descriptor: None,
                level: "error".to_string(),
                message: Message {
                    text: e.reason.clone(),
                },
                locations: vec![Location {
                    physical_location: PhysicalLocation {
                        artifact_location: ArtifactLocation { uri: file_uri },
                        region: Region { start_line: 1 },
                    },
                    message: None,
                }],
            }
        })
        .collect();
    notifications.extend(run.coverage_gaps.iter().map(|g| {
        let gap_uri = if is_git_scan {
            roots
                .iter()
                .find_map(|r| g.file.strip_prefix(r).ok())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| g.file.display().to_string())
        } else {
            g.file.display().to_string()
        };
        Notification {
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
                    artifact_location: ArtifactLocation { uri: gap_uri },
                    region: Region { start_line: g.line },
                },
                message: None,
            }],
        }
    }));

    let invocations = vec![Invocation {
        execution_successful: true,
        tool_execution_notifications: notifications,
    }];

    let version_control_provenance = if let Some(ref gp) = run.git_provenance {
        vec![VersionControlDetails {
            repository_uri: gp.repository_url.clone(),
            revision_id: gp.revision_id.clone(),
            branch: gp.branch.clone(),
        }]
    } else {
        Vec::new()
    };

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
            version_control_provenance,
        }],
    }
}

fn finding_to_result(
    finding: &crate::engine::Finding,
    rules: &RuleSet,
    roots: &[PathBuf],
    is_git_scan: bool,
) -> SarifResult {
    let sink_step = finding.code_flow.last();
    let sink_file = sink_step.map(|s| &s.file).unwrap_or(&finding.file);
    let sink_uri = if is_git_scan {
        roots
            .iter()
            .find_map(|r| sink_file.strip_prefix(r).ok())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| sink_file.display().to_string())
    } else {
        sink_file.display().to_string()
    };
    let sink_line = sink_step.map(|s| s.line).unwrap_or(1);

    let thread_flow_locations = finding
        .code_flow
        .iter()
        .map(|step| {
            let step_file_display = if is_git_scan {
                roots
                    .iter()
                    .find_map(|r| step.file.strip_prefix(r).ok())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| step.file.display().to_string())
            } else {
                step.file.display().to_string()
            };
            ThreadFlowLocation {
                location: Location {
                    physical_location: PhysicalLocation {
                        artifact_location: ArtifactLocation {
                            uri: step_file_display.clone(),
                        },
                        region: Region {
                            start_line: step.line,
                        },
                    },
                    message: Some(Message {
                        text: if roots.len() > 1 && !is_git_scan {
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
                                step.message, step.function, step_file_display,
                            )
                        },
                    }),
                },
            }
        })
        .collect();

    let mut taxa = Vec::new();
    let mappings: Vec<&crate::rules::CweAttackMapping> =
        rules.attack_mappings_for(&finding.cwe_id).collect();

    if !mappings.is_empty() {
        let find_tax_index = |name: &str| -> usize {
            rules
                .attack_mappings
                .as_ref()
                .and_then(|m| m.taxonomies.iter().position(|t| t.name == name))
                .unwrap_or(match name {
                    "CWE" => 0,
                    "CAPEC" => 1,
                    "ATT&CK" => 2,
                    "ATLAS" => 3,
                    _ => 0,
                })
        };

        taxa.push(ReportingDescriptorReference {
            id: finding.cwe_id.clone(),
            tool_component: Some(ToolComponentReference {
                name: "CWE".to_string(),
                index: Some(find_tax_index("CWE")),
                guid: None,
            }),
        });

        for mapping in mappings {
            if !mapping.capec_id.is_empty() {
                taxa.push(ReportingDescriptorReference {
                    id: mapping.capec_id.clone(),
                    tool_component: Some(ToolComponentReference {
                        name: "CAPEC".to_string(),
                        index: Some(find_tax_index("CAPEC")),
                        guid: None,
                    }),
                });
            }

            for tech_id in &mapping.attack_technique_ids {
                taxa.push(ReportingDescriptorReference {
                    id: tech_id.clone(),
                    tool_component: Some(ToolComponentReference {
                        name: "ATT&CK".to_string(),
                        index: Some(find_tax_index("ATT&CK")),
                        guid: None,
                    }),
                });
            }

            for atlas_id in &mapping.atlas_technique_ids {
                taxa.push(ReportingDescriptorReference {
                    id: atlas_id.clone(),
                    tool_component: Some(ToolComponentReference {
                        name: "ATLAS".to_string(),
                        index: Some(find_tax_index("ATLAS")),
                        guid: None,
                    }),
                });
            }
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
                artifact_location: ArtifactLocation { uri: sink_uri },
                region: Region {
                    start_line: sink_line,
                },
            },
            message: None,
        }],
        taxa,
        code_flows: vec![CodeFlow {
            thread_flows: vec![ThreadFlow {
                locations: thread_flow_locations,
            }],
        }],
        properties: None,
    }
}

#[allow(dead_code)]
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
                || loc_a.location.message.as_ref().map(|m| &m.text)
                    != loc_b.location.message.as_ref().map(|m| &m.text)
            {
                return false;
            }
        }
    }
    true
}

fn build_reporting_descriptor(
    cwe_id: &str,
    description: &str,
    rules: &RuleSet,
) -> ReportingDescriptor {
    let mut relationships = Vec::new();
    let mut tags = vec!["security".to_string(), cwe_id.to_string()];

    if let Some(ref mappings_file) = rules.attack_mappings {
        // 1. CWE relationship
        if let Some((idx, cwe_tax)) = mappings_file
            .taxonomies
            .iter()
            .enumerate()
            .find(|(_, t)| t.name == "CWE")
        {
            relationships.push(ReportingDescriptorRelationship {
                target: ReportingDescriptorReference {
                    id: cwe_id.to_string(),
                    tool_component: Some(ToolComponentReference {
                        name: "CWE".to_string(),
                        index: Some(idx),
                        guid: cwe_tax.guid.clone(),
                    }),
                },
                kinds: vec!["relevant".to_string()],
            });
        }

        // 2. CAPEC, ATT&CK, ATLAS relationships from attack_mappings_for
        for mapping in rules.attack_mappings_for(cwe_id) {
            if !mapping.capec_id.is_empty() {
                if let Some((idx, capec_tax)) = mappings_file
                    .taxonomies
                    .iter()
                    .enumerate()
                    .find(|(_, t)| t.name == "CAPEC")
                {
                    relationships.push(ReportingDescriptorRelationship {
                        target: ReportingDescriptorReference {
                            id: mapping.capec_id.clone(),
                            tool_component: Some(ToolComponentReference {
                                name: "CAPEC".to_string(),
                                index: Some(idx),
                                guid: capec_tax.guid.clone(),
                            }),
                        },
                        kinds: vec!["relevant".to_string()],
                    });
                }
                if !tags.contains(&mapping.capec_id) {
                    tags.push(mapping.capec_id.clone());
                }
            }

            for tech_id in &mapping.attack_technique_ids {
                if let Some((idx, attack_tax)) = mappings_file
                    .taxonomies
                    .iter()
                    .enumerate()
                    .find(|(_, t)| t.name == "ATT&CK")
                {
                    relationships.push(ReportingDescriptorRelationship {
                        target: ReportingDescriptorReference {
                            id: tech_id.clone(),
                            tool_component: Some(ToolComponentReference {
                                name: "ATT&CK".to_string(),
                                index: Some(idx),
                                guid: attack_tax.guid.clone(),
                            }),
                        },
                        kinds: vec!["relevant".to_string()],
                    });
                }
                if !tags.contains(tech_id) {
                    tags.push(tech_id.clone());
                }
            }

            for atlas_id in &mapping.atlas_technique_ids {
                if let Some((idx, atlas_tax)) = mappings_file
                    .taxonomies
                    .iter()
                    .enumerate()
                    .find(|(_, t)| t.name == "ATLAS")
                {
                    relationships.push(ReportingDescriptorRelationship {
                        target: ReportingDescriptorReference {
                            id: atlas_id.clone(),
                            tool_component: Some(ToolComponentReference {
                                name: "ATLAS".to_string(),
                                index: Some(idx),
                                guid: atlas_tax.guid.clone(),
                            }),
                        },
                        kinds: vec!["relevant".to_string()],
                    });
                }
                if !tags.contains(atlas_id) {
                    tags.push(atlas_id.clone());
                }
            }
        }
    }

    let relationships_opt = if relationships.is_empty() {
        None
    } else {
        Some(relationships)
    };

    let desc_text = if description.is_empty() {
        crate::report::cwe_name(cwe_id).to_string()
    } else {
        description.to_string()
    };

    ReportingDescriptor {
        id: cwe_id.to_string(),
        name: cwe_id.to_lowercase(),
        short_description: Message {
            text: desc_text,
        },
        relationships: relationships_opt,
        properties: Some(ReportingDescriptorProperties { tags }),
    }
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
                        name: "CWE".to_string(),
                        version: "4.13".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("c0e86b24-42f4-41d3-9821-6b94e019b881".to_string()),
                        information_uri: None,
                    },
                    TaxonomyDefinition {
                        name: "CAPEC".to_string(),
                        version: "3.9".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("747285a8-c2b6-455b-8d19-4a47bc3c0250".to_string()),
                        information_uri: None,
                    },
                    TaxonomyDefinition {
                        name: "ATT&CK".to_string(),
                        version: "v14".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("3d640248-2e06-4b68-b7a4-8ec5e7f12e2e".to_string()),
                        information_uri: None,
                    },
                    TaxonomyDefinition {
                        name: "ATLAS".to_string(),
                        version: "v4.0".to_string(),
                        organization: "MITRE".to_string(),
                        guid: Some("9b87f431-7e82-411a-b62a-89a1843bcf20".to_string()),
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

        let doc = to_sarif(&run, &rules, &[]);
        assert_eq!(doc.runs.len(), 1);
        let run_doc = &doc.runs[0];
        assert_eq!(run_doc.tool.driver.supported_taxonomies.len(), 4);
        assert_eq!(run_doc.tool.driver.supported_taxonomies[0].name, "CWE");
        assert_eq!(run_doc.tool.driver.supported_taxonomies[0].index, Some(0));
        assert_eq!(run_doc.tool.driver.supported_taxonomies[1].name, "CAPEC");
        assert_eq!(run_doc.tool.driver.supported_taxonomies[1].index, Some(1));
        assert_eq!(run_doc.tool.driver.supported_taxonomies[2].name, "ATT&CK");
        assert_eq!(run_doc.tool.driver.supported_taxonomies[2].index, Some(2));
        assert_eq!(run_doc.tool.driver.supported_taxonomies[3].name, "ATLAS");
        assert_eq!(run_doc.tool.driver.supported_taxonomies[3].index, Some(3));
        assert_eq!(run_doc.taxonomies.len(), 4);
        assert_eq!(run_doc.taxonomies[0].name, "CWE");
        assert_eq!(run_doc.taxonomies[1].name, "CAPEC");
        assert_eq!(run_doc.taxonomies[2].name, "ATT&CK");
        assert_eq!(run_doc.taxonomies[3].name, "ATLAS");

        assert_eq!(run_doc.results.len(), 1);
        let res = &run_doc.results[0];
        assert_eq!(res.taxa.len(), 4);
        assert_eq!(res.taxa[0].id, "CWE-078");
        assert_eq!(res.taxa[0].tool_component.as_ref().unwrap().name, "CWE");
        assert_eq!(res.taxa[0].tool_component.as_ref().unwrap().index, Some(0));
        assert_eq!(res.taxa[1].id, "CAPEC-88");
        assert_eq!(res.taxa[1].tool_component.as_ref().unwrap().name, "CAPEC");
        assert_eq!(res.taxa[1].tool_component.as_ref().unwrap().index, Some(1));
        assert_eq!(res.taxa[2].id, "T1059");
        assert_eq!(res.taxa[2].tool_component.as_ref().unwrap().name, "ATT&CK");
        assert_eq!(res.taxa[2].tool_component.as_ref().unwrap().index, Some(2));
        assert_eq!(res.taxa[3].id, "T1059.004");
        assert_eq!(res.taxa[3].tool_component.as_ref().unwrap().name, "ATT&CK");
        assert_eq!(res.taxa[3].tool_component.as_ref().unwrap().index, Some(2));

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
        assert!(!json.contains(r#""properties""#));
    }

    #[test]
    fn test_sarif_result_omits_properties_when_none() {
        let run = ScanRun {
            tool_version: "0.1.0".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-089".to_string(),
                message: "sql sink".to_string(),
                file: PathBuf::from("app.py"),
                function: "handler".to_string(),
                code_flow: vec![],
                level: "error",
            }],
            ..Default::default()
        };
        let doc = to_sarif(&run, &RuleSet::default(), &[]);
        assert!(doc.runs[0].results[0].properties.is_none());
        let json = to_json_string(&doc).unwrap();
        assert!(!json.contains(r#""properties""#));
    }
}

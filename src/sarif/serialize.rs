//! `ScanRun` -> SARIF v2.1.0 JSON (FR-005, FR-006). `tool.driver.rules[]` is derived
//! dynamically from whatever `DetectionRule`s were actually loaded (not a hardcoded list of 9)
//! so it never drifts from the rule set actually in effect for a given run.

use std::collections::BTreeMap;

use crate::engine::ScanRun;
use crate::rules::{Kind, RuleSet};

use super::model::{
    ArtifactLocation, CodeFlow, Driver, Invocation, Location, Message, Notification,
    NotificationDescriptor, PhysicalLocation, Region, ReportingDescriptor, Run, SarifDocument,
    SarifResult, ThreadFlow, ThreadFlowLocation, Tool,
};

/// Fixed, documented `descriptor.id` for a coverage-gap notification
/// (`contracts/coverage-gap-output.md`) — distinguishes it from Phase 1's own parse-error
/// notifications and from a `result` without string-matching `message.text`.
const COVERAGE_GAP_DESCRIPTOR_ID: &str = "flowscope/coverage-gap";

pub fn to_sarif(run: &ScanRun, rules: &RuleSet) -> SarifDocument {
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

    let results = run.findings.iter().map(finding_to_result).collect();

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
                },
            },
            results,
            invocations,
        }],
    }
}

fn finding_to_result(finding: &crate::engine::Finding) -> SarifResult {
    let uri = finding.file.display().to_string();
    let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(1);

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
                // (contracts/cli-interface-addendum.md), applied uniformly to every step
                // including single-file findings.
                text: format!(
                    "{} (in function '{}', file '{}')",
                    step.message,
                    step.function,
                    step.file.display()
                ),
            },
        })
        .collect();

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
        code_flows: vec![CodeFlow {
            thread_flows: vec![ThreadFlow {
                locations: thread_flow_locations,
            }],
        }],
    }
}

pub fn to_json_string(doc: &SarifDocument) -> serde_json::Result<String> {
    serde_json::to_string_pretty(doc)
}

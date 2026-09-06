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
    NotificationDescriptor, PhysicalLocation, Region, ReportingDescriptor, Run, SarifDocument,
    SarifResult, ThreadFlow, ThreadFlowLocation, Tool,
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

    let results = run
        .findings
        .iter()
        .map(|f| finding_to_result(f, roots))
        .collect();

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

fn finding_to_result(finding: &crate::engine::Finding, roots: &[PathBuf]) -> SarifResult {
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

//! In-memory document manager and sub-15ms real-time taint analysis engine.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::engine;
use crate::engine::summary::SummaryMap;
use crate::ir::parser::parse_file;
use crate::lsp::protocol::{
    CodeAction, CodeActionParams, Diagnostic, DiagnosticRelatedInformation, Location, Position,
    Range, TextDocumentItem, TextEdit, WorkspaceEdit,
};
use crate::rules::{RuleSet, load_attack_mappings, load_invariant_rules, load_rules};

pub struct DocumentState {
    pub uri: String,
    pub content: String,
    pub version: i32,
    pub language_id: String,
}

pub struct LspHandler {
    pub documents: HashMap<String, DocumentState>,
    pub rule_set: RuleSet,
    pub summary_cache: Option<SummaryMap>,
}

impl LspHandler {
    pub fn new(rules_path: Option<&Path>) -> Self {
        let rules_dir = rules_path.unwrap_or_else(|| Path::new("rules"));
        let mut rule_set = load_rules(rules_dir).unwrap_or_default();

        let parent_dir = rules_dir.parent().unwrap_or(rules_dir);
        let direct_mappings = rules_dir.join("mappings/mitre.json");
        let mappings_path = if direct_mappings.exists() {
            direct_mappings
        } else {
            parent_dir.join("mappings/mitre.json")
        };
        if mappings_path.exists()
            && let Ok(mappings) = load_attack_mappings(&mappings_path)
        {
            rule_set.attack_mappings = Some(mappings);
        }

        let direct_invariants = rules_dir.join("invariants");
        let invariants_dir = if direct_invariants.exists() {
            direct_invariants
        } else {
            parent_dir.join("invariants")
        };
        if invariants_dir.exists()
            && let Ok(invs) = load_invariant_rules(&invariants_dir)
        {
            rule_set.invariant_rules = invs;
        }

        Self {
            documents: HashMap::new(),
            rule_set,
            summary_cache: Some(HashMap::new()),
        }
    }

    pub fn open_document(&mut self, item: TextDocumentItem) -> Vec<Diagnostic> {
        let mut cache = self.summary_cache.take().unwrap_or_default();
        let diags = self.analyze_text_with_cache(&item.uri, &item.text, &mut cache);
        self.summary_cache = Some(cache);
        self.documents.insert(
            item.uri.clone(),
            DocumentState {
                uri: item.uri,
                content: item.text,
                version: item.version,
                language_id: item.language_id,
            },
        );
        diags
    }

    pub fn update_document(
        &mut self,
        uri: &str,
        new_text: &str,
        version: i32,
    ) -> Option<Vec<Diagnostic>> {
        let doc = self.documents.get_mut(uri)?;
        doc.content = new_text.to_string();
        doc.version = version;
        let mut cache = self.summary_cache.take().unwrap_or_default();
        let diags = self.analyze_text_with_cache(uri, new_text, &mut cache);
        self.summary_cache = Some(cache);
        Some(diags)
    }

    pub fn close_document(&mut self, uri: &str) {
        self.documents.remove(uri);
    }

    pub fn get_document(&self, uri: &str) -> Option<&DocumentState> {
        self.documents.get(uri)
    }

    pub fn analyze_text(&self, uri: &str, content: &str) -> Vec<Diagnostic> {
        let mut local_cache = self.summary_cache.clone().unwrap_or_default();
        self.analyze_text_with_cache(uri, content, &mut local_cache)
    }

    fn analyze_text_with_cache(
        &self,
        uri: &str,
        content: &str,
        local_cache: &mut SummaryMap,
    ) -> Vec<Diagnostic> {
        let file_path = uri_to_path(uri);
        let Ok(source_file) = parse_file(&file_path, content) else {
            return Vec::new();
        };

        let mut diagnostics = Vec::new();
        let parsed_files = vec![source_file.clone()];

        let mut function_index = HashMap::new();
        for sf in &parsed_files {
            for func in &sf.functions {
                function_index.insert((sf.path.clone(), func.name.clone()), func);
            }
        }
        // Phase 23 (design spec 3.2): built once alongside `function_index` — see `cli::mod`'s
        // own call site for the full rationale (review finding #4).
        let class_index = engine::propagate::build_class_index(&function_index);
        // Phase 23, Task 4 (design spec 3.4): built once alongside `class_index` — see
        // `engine::naming::build_class_hierarchy_index` for the full rationale.
        let class_hierarchy_index = engine::naming::build_class_hierarchy_index(&parsed_files);
        // Phase 23, Task 5 (design spec 3.5): built once alongside `class_index`/
        // `class_hierarchy_index` — see `engine::propagate::build_class_schema_index` for the
        // full rationale.
        let class_schema_index = engine::propagate::build_class_schema_index(&parsed_files);

        let package_root = file_path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let naming_env = engine::naming::build(&parsed_files, &[package_root]);

        let computation = engine::summary::compute_summaries_in_memory(
            &parsed_files,
            &naming_env,
            &self.rule_set,
            local_cache,
            10000,
            None,
        );

        let mut findings = Vec::new();
        findings.extend(engine::invariants::check_invariants_for_file(
            &source_file,
            &self.rule_set,
        ));

        for func in &source_file.functions {
            findings.extend(engine::propagate::analyze_function_composed(
                &source_file.path,
                func,
                &self.rule_set,
                Some(&function_index),
                Some(&computation.summaries),
                Some(&naming_env),
                None,
                Some(&class_index),
                Some(&class_hierarchy_index),
                Some(&class_schema_index),
            ));
        }

        for finding in findings {
            let sink_line = finding
                .code_flow
                .last()
                .map(|s| s.line)
                .unwrap_or(1);
            let lsp_line = sink_line.saturating_sub(1) as u32;

            let related_info: Vec<DiagnosticRelatedInformation> = finding
                .code_flow
                .iter()
                .map(|step| DiagnosticRelatedInformation {
                    location: Location {
                        uri: uri.to_string(),
                        range: Range {
                            start: Position {
                                line: step.line.saturating_sub(1) as u32,
                                character: 0,
                            },
                            end: Position {
                                line: step.line.saturating_sub(1) as u32,
                                character: 100,
                            },
                        },
                    },
                    message: step.message.clone(),
                })
                .collect();

            diagnostics.push(Diagnostic {
                range: Range {
                    start: Position {
                        line: lsp_line,
                        character: 0,
                    },
                    end: Position {
                        line: lsp_line,
                        character: 100,
                    },
                },
                severity: Some(1), // Error
                code: Some(finding.cwe_id.clone()),
                source: Some("flowscope".to_string()),
                message: finding.message,
                related_information: if related_info.is_empty() {
                    None
                } else {
                    Some(related_info)
                },
            });
        }

        diagnostics
    }

    pub fn code_actions(&self, params: CodeActionParams) -> Vec<CodeAction> {
        let uri = &params.text_document.uri;
        let mut actions = Vec::new();
        let uses_slash_comments = uri.ends_with(".js")
            || uri.ends_with(".ts")
            || uri.ends_with(".jsx")
            || uri.ends_with(".tsx")
            || uri.ends_with(".mjs")
            || uri.ends_with(".cjs")
            || uri.ends_with(".go");

        for diag in &params.context.diagnostics {
            let Some(code) = &diag.code else {
                continue;
            };

            let comment_prefix = if uses_slash_comments { "//" } else { "#" };
            let ignore_comment = format!("{comment_prefix} flowscope: ignore[{code}]\n");

            let mut changes = HashMap::new();
            changes.insert(
                uri.clone(),
                vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: diag.range.start.line,
                            character: 0,
                        },
                        end: Position {
                            line: diag.range.start.line,
                            character: 0,
                        },
                    },
                    new_text: ignore_comment,
                }],
            );

            actions.push(CodeAction {
                title: format!("Suppress Flowscope {code} on this line"),
                kind: Some("quickfix".to_string()),
                edit: Some(WorkspaceEdit {
                    changes: Some(changes),
                }),
                is_preferred: Some(true),
            });
        }

        actions
    }
}

fn uri_to_path(uri: &str) -> PathBuf {
    if let Some(stripped) = uri.strip_prefix("file://") {
        PathBuf::from(stripped)
    } else {
        PathBuf::from(uri)
    }
}

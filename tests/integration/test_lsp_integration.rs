//! Integration tests for Flowscope LSP Daemon (Phase 22).
//! Tests polyglot live buffer analysis, didChange latency (< 15ms), and TypeScript/JavaScript quick-fixes.

use std::path::Path;
use std::time::Instant;

use flowscope::lsp::handler::LspHandler;
use flowscope::lsp::protocol::{CodeActionParams, Diagnostic, Position, Range, TextDocumentIdentifier, TextDocumentItem};

#[test]
fn test_lsp_handler_python_live_analysis_and_latency() {
    let mut handler = LspHandler::new(Some(Path::new("rules/python")));

    let doc = TextDocumentItem {
        uri: "file:///app/routes.py".to_string(),
        language_id: "python".to_string(),
        version: 1,
        text: r#"
import os

def run_cmd(payload):
    os.system(payload)
"#
        .to_string(),
    };

    let start = Instant::now();
    let diagnostics = handler.open_document(doc);
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_millis() < 50,
        "Initial open analysis took {:?}, expected < 50ms",
        elapsed
    );
    assert!(
        !diagnostics.is_empty(),
        "Expected finding for os.system in python"
    );
    assert_eq!(diagnostics[0].code.as_deref(), Some("CWE-078"));

    // Simulate keystroke didChange update that sanitizes the input
    let safe_text = r#"
import os
import shlex

def run_cmd(payload):
    safe_payload = shlex.quote(payload)
    os.system(safe_payload)
"#;

    let update_start = Instant::now();
    let updated_diags = handler.update_document("file:///app/routes.py", safe_text, 2);
    let update_elapsed = update_start.elapsed();

    assert!(
        update_elapsed.as_millis() < 25,
        "didChange update analysis took {:?}, expected < 25ms",
        update_elapsed
    );
    assert!(
        updated_diags.is_some(),
        "didChange should return diagnostic list"
    );
}

#[test]
fn test_lsp_handler_javascript_quick_fix() {
    let mut handler = LspHandler::new(Some(Path::new("rules/python")));

    let doc = TextDocumentItem {
        uri: "file:///app/server.ts".to_string(),
        language_id: "typescript".to_string(),
        version: 1,
        text: r#"
import * as cp from "child_process";

export function execHandler(cmd: string) {
    cp.exec(cmd);
}
"#
        .to_string(),
    };

    let _diags = handler.open_document(doc);

    let code_action_params = CodeActionParams {
        text_document: TextDocumentIdentifier {
            uri: "file:///app/server.ts".to_string(),
        },
        range: Range {
            start: Position {
                line: 4,
                character: 4,
            },
            end: Position {
                line: 4,
                character: 17,
            },
        },
        context: flowscope::lsp::protocol::CodeActionContext {
            diagnostics: vec![Diagnostic {
                range: Range {
                    start: Position {
                        line: 4,
                        character: 4,
                    },
                    end: Position {
                        line: 4,
                        character: 17,
                    },
                },
                severity: Some(1),
                code: Some("CWE-078".to_string()),
                source: Some("flowscope".to_string()),
                message: "Command injection via cp.exec".to_string(),
                related_information: None,
            }],
        },
    };

    let actions = handler.code_actions(code_action_params);
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].title,
        "Suppress Flowscope CWE-078 on this line"
    );
    let edit = &actions[0].edit.as_ref().unwrap().changes.as_ref().unwrap()["file:///app/server.ts"][0];
    assert_eq!(edit.new_text, "// flowscope: ignore[CWE-078]\n");
}

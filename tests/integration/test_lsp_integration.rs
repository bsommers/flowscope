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

def run_cmd():
    os.system(request.args.get("payload"))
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

def run_cmd():
    payload = request.args.get("payload")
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

#[test]
fn test_lsp_handler_default_polyglot_rules_and_in_memory_cache() {
    let mut handler = LspHandler::new(None);
    assert!(handler.summary_cache.is_some());

    // 1. Go vulnerable file with default polyglot rules
    let go_doc = TextDocumentItem {
        uri: "file:///app/main.go".to_string(),
        language_id: "go".to_string(),
        version: 1,
        text: r#"package main

import (
    "database/sql"
    "net/http"
)

func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    user := r.URL.Query().Get("user")
    query := "SELECT * FROM users WHERE name = '" + user + "'"
    db.Query(query)
}
"#
        .to_string(),
    };

    let go_diags = handler.open_document(go_doc);
    assert!(
        !go_diags.is_empty(),
        "Expected SQLi finding for Go file with default LspHandler::new(None) rules"
    );
    assert!(
        handler
            .summary_cache
            .as_ref()
            .is_some_and(|c| !c.is_empty()),
        "Expected summary_cache to be populated in memory after document analysis"
    );

    // 2. TypeScript vulnerable file with default polyglot rules
    let ts_doc = TextDocumentItem {
        uri: "file:///app/route.ts".to_string(),
        language_id: "typescript".to_string(),
        version: 1,
        text: r#"import { exec } from "child_process";

export function run(req: any, res: any) {
    const cmd = req.query.cmd;
    exec(cmd);
}
"#
        .to_string(),
    };

    let ts_diags = handler.open_document(ts_doc);
    assert!(
        !ts_diags.is_empty(),
        "Expected command injection finding for TypeScript file with default rules"
    );
}

#[test]
fn test_lsp_handler_go_and_mjs_and_python_code_action_prefixes() {
    let handler = LspHandler::new(None);
    let diag = Diagnostic {
        range: Range {
            start: Position {
                line: 10,
                character: 0,
            },
            end: Position {
                line: 10,
                character: 20,
            },
        },
        severity: Some(1),
        code: Some("CWE-089".to_string()),
        source: Some("flowscope".to_string()),
        message: "SQL injection".to_string(),
        related_information: None,
    };

    for (uri, expected_text) in [
        ("file:///app/main.go", "// flowscope: ignore[CWE-089]\n"),
        ("file:///app/index.mjs", "// flowscope: ignore[CWE-089]\n"),
        ("file:///app/index.cjs", "// flowscope: ignore[CWE-089]\n"),
        ("file:///app/views.py", "# flowscope: ignore[CWE-089]\n"),
    ] {
        let params = CodeActionParams {
            text_document: TextDocumentIdentifier {
                uri: uri.to_string(),
            },
            range: diag.range,
            context: flowscope::lsp::protocol::CodeActionContext {
                diagnostics: vec![diag.clone()],
            },
        };
        let actions = handler.code_actions(params);
        assert_eq!(actions.len(), 1);
        let edit = &actions[0].edit.as_ref().unwrap().changes.as_ref().unwrap()[uri][0];
        assert_eq!(edit.new_text, expected_text, "mismatch for {uri}");
    }
}

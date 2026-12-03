//! Contract tests for Flowscope Language Server Protocol (LSP) Daemon (Phase 22).

use std::io::Cursor;
use std::path::Path;

use serde_json::json;

fn frame_msg(val: &serde_json::Value) -> Vec<u8> {
    let s = serde_json::to_string(val).unwrap();
    format!("Content-Length: {}\r\n\r\n{}", s.len(), s).into_bytes()
}

#[test]
fn test_lsp_initialize_and_shutdown_lifecycle() {
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": null,
            "rootUri": null,
            "capabilities": {}
        }
    });

    let shutdown_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "shutdown"
    });

    let exit_notif = json!({
        "jsonrpc": "2.0",
        "method": "exit"
    });

    let mut input = Vec::new();
    input.extend(frame_msg(&init_req));
    input.extend(frame_msg(&shutdown_req));
    input.extend(frame_msg(&exit_notif));

    let reader = Cursor::new(input);
    let mut writer = Vec::new();

    let res = flowscope::lsp::run_server(reader, &mut writer, Some(Path::new("rules/python")));
    assert!(res.is_ok(), "Server loop should succeed");

    let mut out_reader = Cursor::new(writer);
    let init_resp_str = flowscope::lsp::read_message(&mut out_reader)
        .expect("read message")
        .expect("must have response");

    let init_resp: serde_json::Value = serde_json::from_str(&init_resp_str).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["capabilities"]["textDocumentSync"], 1);
    assert_eq!(
        init_resp["result"]["capabilities"]["codeActionProvider"],
        true
    );
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "flowscope-lsp"
    );

    let shutdown_resp_str = flowscope::lsp::read_message(&mut out_reader)
        .expect("read message")
        .expect("must have shutdown response");
    let shutdown_resp: serde_json::Value = serde_json::from_str(&shutdown_resp_str).unwrap();
    assert_eq!(shutdown_resp["id"], 2);
    assert_eq!(shutdown_resp["result"], serde_json::Value::Null);
}

#[test]
fn test_lsp_live_diagnostics_and_code_actions() {
    let py_code = r#"
import os

def vulnerable_handler():
    os.system(request.args.get("user_input"))
"#;

    let did_open = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": "file:///workspace/handler.py",
                "languageId": "python",
                "version": 1,
                "text": py_code
            }
        }
    });

    let code_action_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "textDocument/codeAction",
        "params": {
            "textDocument": {
                "uri": "file:///workspace/handler.py"
            },
            "range": {
                "start": { "line": 4, "character": 0 },
                "end": { "line": 4, "character": 25 }
            },
            "context": {
                "diagnostics": [
                    {
                        "range": {
                            "start": { "line": 4, "character": 0 },
                            "end": { "line": 4, "character": 25 }
                        },
                        "code": "CWE-078",
                        "message": "Untrusted input reaches os.system call",
                        "severity": 1,
                        "source": "flowscope"
                    }
                ]
            }
        }
    });

    let did_close = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didClose",
        "params": {
            "textDocument": {
                "uri": "file:///workspace/handler.py"
            }
        }
    });

    let exit_notif = json!({
        "jsonrpc": "2.0",
        "method": "exit"
    });

    let mut input = Vec::new();
    input.extend(frame_msg(&did_open));
    input.extend(frame_msg(&code_action_req));
    input.extend(frame_msg(&did_close));
    input.extend(frame_msg(&exit_notif));

    let reader = Cursor::new(input);
    let mut writer = Vec::new();

    let res = flowscope::lsp::run_server(reader, &mut writer, Some(Path::new("rules/python")));
    assert!(res.is_ok());

    let mut out_reader = Cursor::new(writer);

    // 1. Diagnostics from didOpen
    let diags_str = flowscope::lsp::read_message(&mut out_reader)
        .unwrap()
        .expect("diagnostics message");
    let diags_val: serde_json::Value = serde_json::from_str(&diags_str).unwrap();
    assert_eq!(diags_val["method"], "textDocument/publishDiagnostics");
    assert_eq!(diags_val["params"]["uri"], "file:///workspace/handler.py");
    let diags = diags_val["params"]["diagnostics"].as_array().unwrap();
    assert!(!diags.is_empty(), "Should report CWE-078 finding");
    assert_eq!(diags[0]["code"], "CWE-078");

    // 2. Code Action response
    let action_str = flowscope::lsp::read_message(&mut out_reader)
        .unwrap()
        .expect("codeAction response");
    let action_val: serde_json::Value = serde_json::from_str(&action_str).unwrap();
    assert_eq!(action_val["id"], 10);
    let actions = action_val["result"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0]["title"],
        "Suppress Flowscope CWE-078 on this line"
    );
    let edit_text = &actions[0]["edit"]["changes"]["file:///workspace/handler.py"][0]["newText"];
    assert_eq!(edit_text, "# flowscope: ignore[CWE-078]\n");

    // 3. Clear diagnostics from didClose
    let close_diags_str = flowscope::lsp::read_message(&mut out_reader)
        .unwrap()
        .expect("close diagnostics message");
    let close_diags_val: serde_json::Value = serde_json::from_str(&close_diags_str).unwrap();
    assert_eq!(close_diags_val["method"], "textDocument/publishDiagnostics");
    assert_eq!(
        close_diags_val["params"]["diagnostics"].as_array().unwrap().len(),
        0
    );
}

#[test]
fn test_lsp_read_message_rejects_oversized_frame() {
    let oversized_len = flowscope::lsp::MAX_LSP_MESSAGE_BYTES + 1;
    let raw = format!("Content-Length: {oversized_len}\r\n\r\n{{}}");
    let mut reader = Cursor::new(raw.into_bytes());

    let err = flowscope::lsp::read_message(&mut reader)
        .expect_err("Content-Length exceeding 32 MiB must return Err before allocating");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("exceeds maximum allowed size"));
}

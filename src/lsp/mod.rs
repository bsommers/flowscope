//! Flowscope Language Server Protocol (LSP) Daemon (Phase 22).
//! Provides real-time IDE diagnostics and quick-fix code actions over stdio JSON-RPC.

pub mod handler;
pub mod protocol;

use std::io::{BufRead, Write};
use std::path::Path;

use self::handler::LspHandler;
use self::protocol::*;

/// Maximum allowed JSON-RPC payload size (32 MiB) to guard against malformed or adversarial
/// `Content-Length` headers causing unbounded allocation.
pub const MAX_LSP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// Reads a Content-Length framed JSON-RPC message from an input stream.
pub fn read_message<R: BufRead>(reader: &mut R) -> std::io::Result<Option<String>> {
    let mut content_length: Option<usize> = None;

    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            return Ok(None);
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            // Header end
            break;
        }

        if let Some(rest) = trimmed.strip_prefix("Content-Length:")
            && let Ok(len) = rest.trim().parse::<usize>()
        {
            content_length = Some(len);
        }
    }

    let Some(len) = content_length else {
        return Ok(None);
    };

    if len > MAX_LSP_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "LSP message Content-Length ({len} bytes) exceeds maximum allowed size ({MAX_LSP_MESSAGE_BYTES} bytes)"
            ),
        ));
    }

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let content = String::from_utf8(body).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid utf-8 in LSP message: {e}"),
        )
    })?;

    Ok(Some(content))
}

/// Writes a Content-Length framed JSON-RPC message to an output stream.
pub fn write_message<W: Write>(writer: &mut W, content: &str) -> std::io::Result<()> {
    let bytes = content.as_bytes();
    write!(
        writer,
        "Content-Length: {}\r\n\r\n{}",
        bytes.len(),
        content
    )?;
    writer.flush()
}

/// Sends a JSON-RPC notification.
pub fn send_notification<W: Write>(
    writer: &mut W,
    method: &str,
    params: serde_json::Value,
) -> std::io::Result<()> {
    let notif = JsonRpcNotification {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params: Some(params),
    };
    let json = serde_json::to_string(&notif).unwrap_or_default();
    write_message(writer, &json)
}

/// Sends a JSON-RPC response.
pub fn send_response<W: Write>(
    writer: &mut W,
    id: Option<serde_json::Value>,
    result: Option<serde_json::Value>,
    error: Option<JsonRpcError>,
) -> std::io::Result<()> {
    let resp = JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result,
        error,
    };
    let json = serde_json::to_string(&resp).unwrap_or_default();
    write_message(writer, &json)
}

/// Main LSP daemon event loop processing JSON-RPC messages from reader and emitting responses to writer.
pub fn run_server<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    rules_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut handler = LspHandler::new(rules_path);
    let mut is_shutdown = false;

    while let Some(msg_str) = read_message(&mut reader)? {
        let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(&msg_str) else {
            continue;
        };

        let method = raw_val.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = raw_val.get("id").cloned();
        let params = raw_val.get("params").cloned();

        match method {
            "initialize" => {
                let result = InitializeResult {
                    capabilities: ServerCapabilities {
                        text_document_sync: 1, // Full document sync
                        code_action_provider: true,
                    },
                    server_info: Some(ServerInfo {
                        name: "flowscope-lsp".to_string(),
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    }),
                };
                send_response(
                    &mut writer,
                    id,
                    Some(serde_json::to_value(result).unwrap_or_default()),
                    None,
                )?;
            }
            "initialized" => {
                // Client confirmed initialization; no response needed
            }
            "textDocument/didOpen" => {
                if let Some(params_val) = params
                    && let Ok(open_params) =
                        serde_json::from_value::<DidOpenTextDocumentParams>(params_val)
                {
                    let uri = open_params.text_document.uri.clone();
                    let diagnostics = handler.open_document(open_params.text_document);
                    let publish = PublishDiagnosticsParams { uri, diagnostics };
                    send_notification(
                        &mut writer,
                        "textDocument/publishDiagnostics",
                        serde_json::to_value(publish).unwrap_or_default(),
                    )?;
                }
            }
            "textDocument/didChange" => {
                if let Some(params_val) = params
                    && let Ok(change_params) =
                        serde_json::from_value::<DidChangeTextDocumentParams>(params_val)
                    && let Some(first_change) = change_params.content_changes.first()
                {
                    let uri = change_params.text_document.uri.clone();
                    if let Some(diagnostics) = handler.update_document(
                        &uri,
                        &first_change.text,
                        change_params.text_document.version,
                    ) {
                        let publish = PublishDiagnosticsParams { uri, diagnostics };
                        send_notification(
                            &mut writer,
                            "textDocument/publishDiagnostics",
                            serde_json::to_value(publish).unwrap_or_default(),
                        )?;
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(params_val) = params
                    && let Ok(save_params) =
                        serde_json::from_value::<DidSaveTextDocumentParams>(params_val)
                {
                    let uri = save_params.text_document.uri;
                    if let Some(content) = handler.get_document(&uri).map(|d| d.content.clone()) {
                        let diagnostics = handler.analyze_text(&uri, &content);
                        let publish = PublishDiagnosticsParams { uri, diagnostics };
                        send_notification(
                            &mut writer,
                            "textDocument/publishDiagnostics",
                            serde_json::to_value(publish).unwrap_or_default(),
                        )?;
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(params_val) = params
                    && let Ok(close_params) =
                        serde_json::from_value::<DidCloseTextDocumentParams>(params_val)
                {
                    let uri = close_params.text_document.uri;
                    handler.close_document(&uri);
                    let publish = PublishDiagnosticsParams {
                        uri,
                        diagnostics: Vec::new(),
                    };
                    send_notification(
                        &mut writer,
                        "textDocument/publishDiagnostics",
                        serde_json::to_value(publish).unwrap_or_default(),
                    )?;
                }
            }
            "textDocument/codeAction" => {
                if let Some(params_val) = params
                    && let Ok(action_params) =
                        serde_json::from_value::<CodeActionParams>(params_val)
                {
                    let actions = handler.code_actions(action_params);
                    send_response(
                        &mut writer,
                        id,
                        Some(serde_json::to_value(actions).unwrap_or_default()),
                        None,
                    )?;
                }
            }
            "shutdown" => {
                is_shutdown = true;
                send_response(&mut writer, id, Some(serde_json::Value::Null), None)?;
            }
            "exit" => {
                break;
            }
            _ => {
                if id.is_some() {
                    send_response(
                        &mut writer,
                        id,
                        None,
                        Some(JsonRpcError {
                            code: -32601,
                            message: format!("Method not found: {method}"),
                            data: None,
                        }),
                    )?;
                }
            }
        }

        if is_shutdown && method == "exit" {
            break;
        }
    }

    Ok(())
}

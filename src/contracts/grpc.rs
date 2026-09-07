//! Protocol Buffer (.proto) proto3 parsing (specs/009-cross-service-grpc-taint, research.md #1):
//! parses service and RPC declarations into `GrpcService` contracts using `tree-sitter-proto`.
//!
//! Dialect scope is fixed at proto3 only: a document with `syntax = "proto2";` or missing
//! `syntax = "proto3";` is rejected as an unavailable contract (never partially parsed).

use super::{ApiContract, ContractParseError, GrpcMethod, GrpcService};

fn text<'a>(node: tree_sitter::Node, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .trim()
}

/// Parses `.proto` source text using `tree-sitter-proto`. Rejects anything not identified as proto3.
pub fn parse_str(source: &str) -> Result<ApiContract, ContractParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_proto::LANGUAGE.into())
        .map_err(|e| ContractParseError {
            message: format!("could not initialize proto parser: {e}"),
        })?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| ContractParseError {
            message: "tree-sitter-proto returned no parse tree".to_string(),
        })?;

    let root = tree.root_node();
    if root.has_error() {
        return Err(ContractParseError {
            message: "syntax error in proto file".to_string(),
        });
    }

    let src = source.as_bytes();
    let mut is_proto3 = false;
    let mut grpc_services = Vec::new();

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "syntax" => {
                let s_text = text(child, src);
                if s_text.contains("\"proto3\"") || s_text.contains("'proto3'") {
                    is_proto3 = true;
                } else {
                    return Err(ContractParseError {
                        message: "only proto3 syntax is supported".to_string(),
                    });
                }
            }
            "service" => {
                if let Some(service) = parse_service(child, src) {
                    grpc_services.push(service);
                }
            }
            _ => {}
        }
    }

    if !is_proto3 {
        return Err(ContractParseError {
            message: "missing syntax = \"proto3\"; declaration".to_string(),
        });
    }

    Ok(ApiContract {
        endpoints: Vec::new(),
        grpc_services,
    })
}

fn parse_service(node: tree_sitter::Node, src: &[u8]) -> Option<GrpcService> {
    // Look for service name
    let mut name = String::new();
    let mut methods = Vec::new();

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "service_name" | "identifier" => {
                if name.is_empty() {
                    name = text(child, src).to_string();
                }
            }
            "rpc" => {
                if let Some(method) = parse_rpc(child, src) {
                    methods.push(method);
                }
            }
            _ => {}
        }
    }

    if name.is_empty()
        && let Some(name_node) = node.child_by_field_name("name")
    {
        name = text(name_node, src).to_string();
    }

    if name.is_empty() {
        None
    } else {
        Some(GrpcService { name, methods })
    }
}

fn parse_rpc(node: tree_sitter::Node, src: &[u8]) -> Option<GrpcMethod> {
    let mut name = String::new();
    let mut input_type = String::new();
    let mut output_type = String::new();

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "rpc_name" | "identifier" => {
                if name.is_empty() {
                    name = text(child, src).to_string();
                }
            }
            "message_type" | "rpc_type" | "type" => {
                if input_type.is_empty() {
                    input_type = text(child, src).to_string();
                } else if output_type.is_empty() {
                    output_type = text(child, src).to_string();
                }
            }
            _ => {}
        }
    }

    if name.is_empty()
        && let Some(n) = node.child_by_field_name("name")
    {
        name = text(n, src).to_string();
    }

    if name.is_empty() {
        None
    } else {
        Some(GrpcMethod {
            name,
            input_type,
            output_type,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_proto3_parses_services_and_methods() {
        let proto = r#"
syntax = "proto3";
package payment;

service PaymentService {
  rpc ProcessPayment (PaymentRequest) returns (PaymentResponse);
  rpc RefundPayment (RefundRequest) returns (RefundResponse);
}
"#;
        let contract = parse_str(proto).expect("should parse proto3");
        assert_eq!(contract.grpc_services.len(), 1);
        let s = &contract.grpc_services[0];
        assert_eq!(s.name, "PaymentService");
        assert_eq!(s.methods.len(), 2);
        assert_eq!(s.methods[0].name, "ProcessPayment");
        assert_eq!(s.methods[1].name, "RefundPayment");
    }

    #[test]
    fn proto2_is_rejected() {
        let proto = r#"
syntax = "proto2";
service Foo {
  rpc Bar (Req) returns (Resp);
}
"#;
        assert!(parse_str(proto).is_err());
    }

    #[test]
    fn missing_syntax_is_rejected() {
        let proto = r#"
service Foo {
  rpc Bar (Req) returns (Resp);
}
"#;
        assert!(parse_str(proto).is_err());
    }
}

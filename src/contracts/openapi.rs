//! OpenAPI 3.x parsing (research.md #2): deserializes the `paths` object directly via `serde` —
//! both `serde_json` and `serde_yaml` are already dependencies (SARIF output, rule-file loading
//! respectively), so this adds no new dependency at all. Only `{path, method, operationId}`
//! triples are read; every schema/component/security section is ignored entirely.
//!
//! Dialect scope is fixed at OpenAPI 3.x only (Clarifications): a document identified as
//! Swagger 2.0 (its own `swagger: "2.0"` key) or lacking a `3.x` `openapi` key is rejected as an
//! unavailable contract — never partially parsed, never a crash (`contracts/
//! service-boundary-resolution.md`'s Inputs section).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::{ApiContract, ContractParseError, Endpoint};

#[derive(Debug, Deserialize)]
struct OpenApiDocument {
    openapi: Option<String>,
    swagger: Option<String>,
    #[serde(default)]
    paths: BTreeMap<String, PathItem>,
}

#[derive(Debug, Deserialize, Default)]
struct PathItem {
    get: Option<Operation>,
    post: Option<Operation>,
    put: Option<Operation>,
    delete: Option<Operation>,
    patch: Option<Operation>,
}

#[derive(Debug, Deserialize)]
struct Operation {
    #[serde(rename = "operationId")]
    operation_id: Option<String>,
}

type MethodAccessor = fn(&PathItem) -> &Option<Operation>;

const METHODS: &[(&str, MethodAccessor)] = &[
    ("get", |p| &p.get),
    ("post", |p| &p.post),
    ("put", |p| &p.put),
    ("delete", |p| &p.delete),
    ("patch", |p| &p.patch),
];

/// Parses OpenAPI source text (JSON or YAML — `serde_yaml::from_str` accepts both). Rejects
/// anything not identified as OpenAPI 3.x (research.md #2, Clarifications).
pub fn parse_str(source: &str) -> Result<ApiContract, ContractParseError> {
    let doc: OpenApiDocument = serde_yaml::from_str(source).map_err(|e| ContractParseError {
        message: format!("could not parse as an OpenAPI document: {e}"),
    })?;

    if doc.swagger.is_some() {
        return Err(ContractParseError {
            message: "Swagger 2.0 documents are out of scope (OpenAPI 3.x only)".to_string(),
        });
    }
    let is_v3 = doc.openapi.as_deref().is_some_and(|v| v.starts_with("3."));
    if !is_v3 {
        return Err(ContractParseError {
            message: "not an OpenAPI 3.x document (missing or non-3.x `openapi` key)".to_string(),
        });
    }

    let mut endpoints = Vec::new();
    for (path, item) in &doc.paths {
        for (method, accessor) in METHODS {
            if let Some(op) = accessor(item) {
                endpoints.push(Endpoint {
                    path: path.clone(),
                    method: method.to_string(),
                    operation_id: op.operation_id.clone(),
                });
            }
        }
    }
    Ok(ApiContract {
        endpoints,
        grpc_services: Vec::new(),
    })
}

#[allow(dead_code)]
pub fn parse_file(path: &Path) -> Result<ApiContract, ContractParseError> {
    let source = fs::read_to_string(path).map_err(|e| ContractParseError {
        message: format!("reading {}: {e}", path.display()),
    })?;
    parse_str(&source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_openapi_v3_json_parses() {
        let doc = r#"{
            "openapi": "3.0.0",
            "paths": {
                "/labels": {
                    "post": {"operationId": "createLabel"}
                }
            }
        }"#;
        let contract = parse_str(doc).expect("parses");
        assert_eq!(contract.endpoints.len(), 1);
        assert_eq!(contract.endpoints[0].path, "/labels");
        assert_eq!(contract.endpoints[0].method, "post");
        assert_eq!(
            contract.endpoints[0].operation_id,
            Some("createLabel".to_string())
        );
    }

    #[test]
    fn valid_openapi_v3_yaml_parses() {
        let doc =
            "openapi: \"3.0.0\"\npaths:\n  /labels:\n    post:\n      operationId: createLabel\n";
        let contract = parse_str(doc).expect("parses");
        assert_eq!(contract.endpoints.len(), 1);
        assert_eq!(contract.endpoints[0].path, "/labels");
    }

    #[test]
    fn swagger_2_0_is_rejected() {
        let doc = r#"{"swagger": "2.0", "paths": {}}"#;
        assert!(parse_str(doc).is_err());
    }

    #[test]
    fn missing_openapi_key_is_rejected() {
        let doc = r#"{"paths": {}}"#;
        assert!(parse_str(doc).is_err());
    }

    #[test]
    fn malformed_document_is_rejected_not_a_panic() {
        let doc = "{ not valid json or yaml : : :";
        assert!(parse_str(doc).is_err());
    }

    #[test]
    fn multiple_methods_on_one_path_all_captured() {
        let doc = r#"{
            "openapi": "3.0.0",
            "paths": {
                "/items": {
                    "get": {"operationId": "listItems"},
                    "post": {"operationId": "createItem"}
                }
            }
        }"#;
        let contract = parse_str(doc).expect("parses");
        assert_eq!(contract.endpoints.len(), 2);
    }
}

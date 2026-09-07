//! Parses real, already-existing API-description artifacts (Phase 5,
//! `specs/008-cross-service-http-taint` & `specs/009-cross-service-grpc-taint`, research.md #2)
//! into an `ApiContract` — never woven into the per-file IR (`data-model.md`), consumed purely by
//! `engine::services` to link a Cross-Service Call Site in one scanned Service to a handler in another.
//! The contract itself is never a subject of vulnerability detection.

pub mod grpc;
pub mod openapi;

use std::path::Path;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub path: String,
    pub method: String,
    pub operation_id: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcMethod {
    pub name: String,
    pub input_type: String,
    pub output_type: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcService {
    pub name: String,
    pub methods: Vec<GrpcMethod>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiContract {
    pub endpoints: Vec<Endpoint>,
    pub grpc_services: Vec<GrpcService>,
}

#[derive(Debug)]
pub struct ContractParseError {
    pub message: String,
}

impl std::fmt::Display for ContractParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// Parses a contract file (.proto or OpenAPI JSON/YAML).
pub fn parse_file(path: &Path) -> Result<ApiContract, ContractParseError> {
    let source = std::fs::read_to_string(path).map_err(|e| ContractParseError {
        message: format!("could not read file {}: {e}", path.display()),
    })?;

    let is_proto = path.extension().is_some_and(|ext| ext == "proto")
        || source.contains("syntax = \"proto3\"")
        || source.contains("syntax = \"proto2\"")
        || source.contains("syntax = 'proto3'")
        || source.contains("syntax = 'proto2'");

    if is_proto {
        grpc::parse_str(&source)
    } else {
        openapi::parse_str(&source)
    }
}

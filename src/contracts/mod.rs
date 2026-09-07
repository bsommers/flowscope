//! Parses real, already-existing API-description artifacts (Phase 5,
//! `specs/008-cross-service-http-taint`, research.md #2) into an `ApiContract` — never woven
//! into the per-file IR (`data-model.md`), consumed purely by `engine::services` to link a
//! Cross-Service Call Site in one scanned Service to a handler in another. The contract itself
//! is never a subject of vulnerability detection.

pub mod openapi;

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub path: String,
    pub method: String,
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ApiContract {
    pub endpoints: Vec<Endpoint>,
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

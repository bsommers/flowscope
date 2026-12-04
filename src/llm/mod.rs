//! Opt-in LLM layer (Phase 11). `flowscope scan` does not call this module.
//!
//! Verdicts and spec mining run only from `flowscope llm`. The default provider
//! is local Ollama. Hosted providers send the prompt off the machine, and only
//! when the user names them. Mined YAML is an unreviewed draft until a person
//! removes the marker and commits it into a rule pack.

pub mod cache;
pub mod mine;
pub mod semantic;
pub mod surface;
pub mod triage;
pub mod verdict;

pub use cache::{CacheKey, DiskCache};
pub use mine::{MineOutcome, MineRequest, mine_specs};
pub use semantic::{
    AUTH_FAMILY_CWES, SemanticFinding, SemanticOutcome, SemanticRequest, detect_semantic_auth,
    semantic_outcome_to_sarif,
};
pub use triage::{TriageOutcome, TriageRequest, triage_sarif};
pub use verdict::{Verdict, request_verdict};

/// Bump this when the verdict prompt changes. Old cache entries then miss.
pub const VERDICT_PROMPT_VERSION: &str = "verdict-v1";

/// Bump this when the spec-mining prompt changes. Old cache entries then miss.
pub const MINE_PROMPT_VERSION: &str = "mine-v1";

/// Bump this when the semantic auth-detector prompt changes. Old cache entries then miss.
pub const SEMANTIC_PROMPT_VERSION: &str = "semantic-v1";

/// Bump this when the false-positive triage prompt changes. Old cache entries then miss.
pub const TRIAGE_PROMPT_VERSION: &str = "triage-v1";

/// Extracts a JSON object slice from an LLM response, stripping markdown fences and surrounding prose.
pub(crate) fn extract_json_object(raw: &str) -> &str {
    let cleaned = crate::remediation::provider::strip_markdown_code_fence(raw).trim();
    if cleaned.starts_with('{') && cleaned.ends_with('}') {
        return cleaned;
    }
    if let (Some(start), Some(end)) = (cleaned.find('{'), cleaned.rfind('}'))
        && start <= end
    {
        return &cleaned[start..=end];
    }
    cleaned
}

/// The layer is off unless the user runs `flowscope llm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LlmConfig {
    pub enabled: bool,
}

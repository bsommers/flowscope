//! Pluggable LLM provider abstraction (Task 2, Phase 13/Spec 021). `LlmProvider` is implemented
//! by an offline deterministic `MockProvider` (used by this plan's own tests — no real LLM calls
//! in CI) and by thin HTTP clients for Anthropic, OpenAI, Gemini, and Ollama. `create_provider`
//! is the single entry point later tasks use to pick an implementation by name.
use crate::remediation::context::IsolatedFindingContext;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub mod anthropic;
pub mod gemini;
pub mod mock;
pub mod ollama;
pub mod openai;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationMessage {
    pub role: String, // "system", "user", "assistant"
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationPromptRequest {
    pub context: IsolatedFindingContext,
    pub conversation_history: Vec<ConversationMessage>,
    pub custom_instructions: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePatchCandidate {
    pub file: PathBuf,
    pub original_snippet: String,
    pub replacement_snippet: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmPatchResponse {
    pub explanation: String,
    pub patches: Vec<FilePatchCandidate>,
    pub raw_response: String,
}

pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String>;
}

/// Strips every entry of `secrets` out of `message`, replacing it with `[REDACTED]`.
///
/// Defense in depth for the one place a credential can realistically escape this module:
/// `ureq` 2.x's `Error::Display` includes the full request URL for BOTH its `Status` and
/// `Transport` variants, so a provider that puts its key anywhere in the URL leaks it verbatim
/// through `generate_patch`'s `Result<_, String>`, out through `coordinate_remediation`, and
/// into the `eprintln!` call sites in `cli::fix` / `remediation::interactive` — i.e. into
/// stderr and CI logs on any 401/429/network failure. Every provider routes its HTTP error
/// formatting through here so a future provider making that mistake fails safe instead of
/// silently repeating the leak.
///
/// Secrets shorter than 8 characters are ignored: an empty or placeholder value would otherwise
/// match everywhere and shred the message without protecting anything.
pub(crate) fn redact_secrets(message: String, secrets: &[&str]) -> String {
    let mut out = message;
    for secret in secrets {
        if secret.len() >= 8 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// The shared "this provider can't turn model output into a patch yet" error.
///
/// All four network-backed providers capture the model's raw text but have no per-vendor
/// response parser, so they can never produce a `FilePatchCandidate`. Returning
/// `Ok(LlmPatchResponse { patches: vec![], .. })` made that indistinguishable from "the model
/// declined to propose a fix" and burned every retry (and every billed API call) before
/// reporting a generic failure. Failing fast with an actionable message is honest about a
/// documented CLI flag that isn't finished, and costs the user exactly one API call.
pub(crate) fn unparsed_response_error(provider: &str, raw_response: &str) -> String {
    format!(
        "provider '{provider}' does not yet parse patches from model output; raw response was \
         captured ({} chars) but not converted to a patch — use --provider mock for automated \
         verification",
        raw_response.len()
    )
}

pub fn create_provider(name: &str, model: Option<&str>) -> Result<Box<dyn LlmProvider>, String> {
    match name.to_lowercase().as_str() {
        "mock" | "offline" => Ok(Box::new(mock::MockProvider::new())),
        "anthropic" | "claude" => Ok(Box::new(anthropic::AnthropicProvider::new(model))),
        "openai" | "gpt" => Ok(Box::new(openai::OpenAiProvider::new(model))),
        "gemini" | "google" => Ok(Box::new(gemini::GeminiProvider::new(model))),
        "ollama" => Ok(Box::new(ollama::OllamaProvider::new(model))),
        unknown => Err(format!("Unknown LLM provider: {unknown}")),
    }
}

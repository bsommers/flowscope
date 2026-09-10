//! Pluggable LLM provider abstraction (Task 2, Phase 13/Spec 021). `LlmProvider` is implemented
//! by an offline deterministic `MockProvider` (used by this plan's own tests — no real LLM calls
//! in CI) and by thin HTTP clients for Anthropic, OpenAI, Gemini, and Ollama. `create_provider`
//! is the single entry point later tasks use to pick an implementation by name.
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use crate::remediation::context::IsolatedFindingContext;

pub mod mock;
pub mod anthropic;
pub mod openai;
pub mod gemini;
pub mod ollama;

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
    fn generate_patch(&self, request: &RemediationPromptRequest) -> Result<LlmPatchResponse, String>;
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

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePatchCandidate {
    pub file: PathBuf,
    pub original_snippet: String,
    pub replacement_snippet: String,
    #[serde(default)]
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Raw text completion used by the opt-in verdict and spec-mining layer.
///
/// Patch generation stays on [`LlmProvider`]. This trait is the seam tests use
/// so a verdict or a mined spec can be replayed without a live server.
pub trait TextCompleter: Send + Sync {
    fn provider_name(&self) -> &str;
    fn model_id(&self) -> &str;
    fn complete(&self, prompt: &str) -> Result<String, String>;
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

/// Formats a structured remediation prompt containing the target finding metadata, code slices,
/// and strict JSON response schema instructions.
pub(crate) fn build_remediation_prompt(request: &RemediationPromptRequest) -> String {
    let target_file = request
        .context
        .target_files
        .first()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let snippets = request
        .context
        .code_snippets
        .iter()
        .map(|slice| {
            format!(
                "// File: {} (lines {}-{})\n{}",
                slice.file.display(),
                slice.start_line,
                slice.end_line,
                slice.content
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");

    let custom = request
        .custom_instructions
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("\nAdditional instructions: {s}"))
        .unwrap_or_default();

    format!(
        "Fix finding {} in {}: {}\n\nCode context:\n{}\n{}\nRespond with JSON matching \
         {{\"explanation\": \"...\", \"patches\": [{{\"file\": \"...\", \"original_snippet\": \"...\", \
         \"replacement_snippet\": \"...\", \"explanation\": \"...\"}}]}}.",
        request.context.cwe_id, target_file, request.context.message, snippets, custom
    )
}

/// Strips optional markdown code fences (` ```json ... ``` ` or ` ``` ... ``` `) and surrounding
/// prose from raw LLM output, returning the inner JSON payload slice.
pub fn strip_markdown_code_fence(raw_text: &str) -> &str {
    let trimmed = raw_text.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return trimmed;
    }
    if let Some(fence_start) = trimmed.find("```") {
        let after_fence = &trimmed[fence_start + 3..];
        let body_start = if let Some(newline_pos) = after_fence.find('\n') {
            let lang_tag = after_fence[..newline_pos].trim();
            if lang_tag.is_empty()
                || lang_tag
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                newline_pos + 1
            } else {
                0
            }
        } else {
            0
        };
        let content_after_open = &after_fence[body_start..];
        if let Some(fence_end) = content_after_open.find("```") {
            return content_after_open[..fence_end].trim();
        }
    }
    trimmed
}

/// Parses structured `Vec<FilePatchCandidate>` from raw LLM text, supporting direct JSON arrays
/// (`[...]`), object wrappers (`{"patches": [...]}`), and markdown-fenced JSON blocks.
pub fn parse_patch_candidates_from_text(raw_text: &str) -> Result<Vec<FilePatchCandidate>, String> {
    let cleaned = strip_markdown_code_fence(raw_text);
    if cleaned.is_empty() {
        return Err("LLM response is empty".to_string());
    }

    let value: serde_json::Value = serde_json::from_str(cleaned)
        .map_err(|e| format!("Failed to parse LLM response as JSON: {e}"))?;

    match value {
        serde_json::Value::Array(_) => serde_json::from_value::<Vec<FilePatchCandidate>>(value)
            .map_err(|e| format!("Failed to deserialize patch candidate array: {e}")),
        serde_json::Value::Object(mut map) => {
            let patches_val = map.remove("patches").ok_or_else(|| {
                "Expected JSON schema {\"patches\": [...]} or [...] in LLM response".to_string()
            })?;
            serde_json::from_value::<Vec<FilePatchCandidate>>(patches_val)
                .map_err(|e| format!("Failed to deserialize \"patches\" field: {e}"))
        }
        _ => Err("Expected JSON schema {\"patches\": [...]} or [...] in LLM response".to_string()),
    }
}

/// Parses raw LLM text from `provider_name` into a full `LlmPatchResponse` with populated
/// `Vec<FilePatchCandidate>` and a synthesized or extracted top-level explanation.
pub fn parse_llm_patch_response(
    provider_name: &str,
    raw_text: &str,
) -> Result<LlmPatchResponse, String> {
    let patches = parse_patch_candidates_from_text(raw_text)?;
    let cleaned = strip_markdown_code_fence(raw_text);
    let top_level_explanation = serde_json::from_str::<serde_json::Value>(cleaned)
        .ok()
        .and_then(|v| {
            v.as_object()
                .and_then(|obj| obj.get("explanation"))
                .and_then(|exp| exp.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });

    let explanation = top_level_explanation
        .or_else(|| {
            patches
                .first()
                .map(|p| p.explanation.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| {
            format!(
                "Parsed {} patch candidate(s) from {provider_name}",
                patches.len()
            )
        });

    Ok(LlmPatchResponse {
        explanation,
        patches,
        raw_response: raw_text.to_string(),
    })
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

/// Selects a text completer. `ollama` talks to a local server. `openai`,
/// `anthropic`, and `gemini` send the prompt to a hosted API. `mock` stays on machine.
pub fn create_completer(name: &str, model: Option<&str>) -> Result<Box<dyn TextCompleter>, String> {
    match name.to_lowercase().as_str() {
        "mock" | "offline" => Ok(Box::new(mock::MockProvider::new())),
        "anthropic" | "claude" => Ok(Box::new(anthropic::AnthropicProvider::new(model))),
        "openai" | "gpt" => Ok(Box::new(openai::OpenAiProvider::new(model))),
        "gemini" | "google" => Ok(Box::new(gemini::GeminiProvider::new(model))),
        "ollama" => Ok(Box::new(ollama::OllamaProvider::new(model))),
        unknown => Err(format!("Unknown LLM provider: {unknown}")),
    }
}

/// Hosted providers send findings and code off the machine. Ollama and mock do not.
pub fn provider_leaves_the_machine(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "openai" | "gpt" | "anthropic" | "claude" | "gemini" | "google"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_direct_json_array_of_patch_candidates() {
        let raw = r#"[{"file": "app.py", "original_snippet": "a", "replacement_snippet": "b", "explanation": "fix"}]"#;
        let patches = parse_patch_candidates_from_text(raw).expect("should parse direct array");
        assert_eq!(
            patches,
            vec![FilePatchCandidate {
                file: PathBuf::from("app.py"),
                original_snippet: "a".to_string(),
                replacement_snippet: "b".to_string(),
                explanation: "fix".to_string(),
            }]
        );
    }

    #[test]
    fn parses_object_wrapper_with_default_patch_explanation() {
        let raw = r#"{"explanation": "overall", "patches": [{"file": "app.py", "original_snippet": "a", "replacement_snippet": "b"}]}"#;
        let response = parse_llm_patch_response("openai", raw).expect("should parse object");
        assert_eq!(response.explanation, "overall");
        assert_eq!(
            response.patches,
            vec![FilePatchCandidate {
                file: PathBuf::from("app.py"),
                original_snippet: "a".to_string(),
                replacement_snippet: "b".to_string(),
                explanation: String::new(),
            }]
        );
    }

    #[test]
    fn parses_markdown_fenced_json_and_plain_fences_with_surrounding_prose() {
        let fenced_json = "Here is the remediation patch:\n```json\n{\"patches\": [{\"file\": \"db.py\", \"original_snippet\": \"old\", \"replacement_snippet\": \"new\", \"explanation\": \"parameterize\"}]}\n```\nApply this change.";
        let patches =
            parse_patch_candidates_from_text(fenced_json).expect("should parse ```json fence");
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].file, PathBuf::from("db.py"));
        assert_eq!(patches[0].explanation, "parameterize");

        let plain_fence = "```\n[{\"file\": \"main.go\", \"original_snippet\": \"x\", \"replacement_snippet\": \"y\"}]\n```";
        let patches2 =
            parse_patch_candidates_from_text(plain_fence).expect("should parse plain ``` fence");
        assert_eq!(patches2.len(), 1);
        assert_eq!(patches2[0].file, PathBuf::from("main.go"));
    }

    #[test]
    fn rejects_empty_invalid_and_schema_mismatch_inputs() {
        assert!(parse_patch_candidates_from_text("   ").is_err());
        assert!(parse_patch_candidates_from_text("```\n   \n```").is_err());
        assert!(parse_patch_candidates_from_text("not json at all").is_err());
        assert!(parse_patch_candidates_from_text(r#"{"explanation": "no patches key"}"#).is_err());
        assert!(parse_patch_candidates_from_text("42").is_err());
    }

    #[test]
    fn ollama_is_selectable_beside_the_hosted_providers() {
        for name in ["ollama", "openai", "anthropic", "gemini"] {
            let completer = create_completer(name, Some("phase11-model")).expect(name);
            assert_eq!(completer.provider_name(), name);
            assert_eq!(completer.model_id(), "phase11-model");
        }
        assert!(!provider_leaves_the_machine("ollama"));
        assert!(!provider_leaves_the_machine("mock"));
        assert!(provider_leaves_the_machine("openai"));
        assert!(provider_leaves_the_machine("anthropic"));
        assert!(provider_leaves_the_machine("gemini"));
    }

    #[test]
    fn redact_secrets_replaces_long_secrets_and_ignores_short_ones() {
        let msg =
            "failed calling https://example.com?key=supersecretkey123 and short=abc".to_string();
        let redacted = redact_secrets(msg, &["supersecretkey123", "abc"]);
        assert_eq!(
            redacted,
            "failed calling https://example.com?key=[REDACTED] and short=abc"
        );
    }
}

//! Thin HTTP client for Anthropic's Messages API. Not exercised by any test in this plan (no
//! API key is set in the test environment) — it only needs to compile cleanly and return a
//! sensible `Err` when `ANTHROPIC_API_KEY` is absent.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, build_remediation_prompt,
    parse_llm_patch_response, redact_secrets,
};

pub struct AnthropicProvider {
    pub model: String,
    pub api_key: Option<String>,
}

impl AnthropicProvider {
    pub fn new(model: Option<&str>) -> Self {
        Self {
            model: model.unwrap_or("claude-3-5-sonnet-20241022").to_string(),
            api_key: std::env::var("ANTHROPIC_API_KEY").ok(),
        }
    }
}

pub(crate) fn extract_anthropic_response(
    res: &serde_json::Value,
) -> Result<LlmPatchResponse, String> {
    let text = res["content"]
        .get(0)
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .ok_or_else(|| "Anthropic response missing content[0].text string".to_string())?;
    parse_llm_patch_response("anthropic", text)
}

impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &str {
        "anthropic"
    }
    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String> {
        let key = self
            .api_key
            .as_ref()
            .ok_or("ANTHROPIC_API_KEY environment variable not set")?;
        let prompt = build_remediation_prompt(request);
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": 2048,
            "messages": [{"role": "user", "content": prompt}]
        });
        let res: serde_json::Value = ureq::post("https://api.anthropic.com/v1/messages")
            .set("x-api-key", key)
            .set("anthropic-version", "2023-06-01")
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| redact_secrets(format!("Anthropic API request failed: {e}"), &[key]))?
            .into_json()
            .map_err(|e| redact_secrets(format!("Failed to parse response: {e}"), &[key]))?;

        extract_anthropic_response(&res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn extracts_anthropic_messages_response() {
        let payload = serde_json::json!({
            "content": [{
                "type": "text",
                "text": "```json\n{\"explanation\": \"Escape HTML output\", \"patches\": [{\"file\": \"views.py\", \"original_snippet\": \"return user_input\", \"replacement_snippet\": \"return html.escape(user_input)\", \"explanation\": \"escape\"}]}\n```"
            }]
        });
        let parsed = extract_anthropic_response(&payload).expect("should parse Anthropic response");
        assert_eq!(parsed.explanation, "Escape HTML output");
        assert_eq!(parsed.patches.len(), 1);
        assert_eq!(parsed.patches[0].file, PathBuf::from("views.py"));
    }

    #[test]
    fn errors_on_missing_or_invalid_anthropic_content() {
        let missing = serde_json::json!({"content": []});
        assert!(extract_anthropic_response(&missing).is_err());

        let invalid = serde_json::json!({"content": [{"text": "not valid json"}]});
        assert!(extract_anthropic_response(&invalid).is_err());
    }
}

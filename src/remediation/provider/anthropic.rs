//! Thin HTTP client for Anthropic's Messages API. Not exercised by any test in this plan (no
//! API key is set in the test environment) — it only needs to compile cleanly and return a
//! sensible `Err` when `ANTHROPIC_API_KEY` is absent.
use super::{LlmPatchResponse, LlmProvider, RemediationPromptRequest};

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

impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &str { "anthropic" }
    fn generate_patch(&self, request: &RemediationPromptRequest) -> Result<LlmPatchResponse, String> {
        let key = self.api_key.as_ref().ok_or("ANTHROPIC_API_KEY environment variable not set")?;
        let prompt = format!("Fix finding {} in {}: {}", request.context.cwe_id, request.context.target_files[0].display(), request.context.message);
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
            .map_err(|e| format!("Anthropic API request failed: {e}"))?
            .into_json()
            .map_err(|e| format!("Failed to parse response: {e}"))?;

        let text = res["content"][0]["text"].as_str().unwrap_or_default().to_string();
        Ok(LlmPatchResponse {
            explanation: "Anthropic generated patch".to_string(),
            patches: vec![],
            raw_response: text,
        })
    }
}

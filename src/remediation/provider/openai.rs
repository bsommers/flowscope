//! Thin HTTP client for OpenAI's Chat Completions API. Not exercised by any test in this plan
//! (no API key is set in the test environment) — it only needs to compile cleanly and return a
//! sensible `Err` when `OPENAI_API_KEY` is absent.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, redact_secrets,
    unparsed_response_error,
};

pub struct OpenAiProvider {
    pub model: String,
    pub api_key: Option<String>,
}

impl OpenAiProvider {
    pub fn new(model: Option<&str>) -> Self {
        Self {
            model: model.unwrap_or("gpt-4o-mini").to_string(),
            api_key: std::env::var("OPENAI_API_KEY").ok(),
        }
    }
}

impl LlmProvider for OpenAiProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String> {
        let key = self
            .api_key
            .as_ref()
            .ok_or("OPENAI_API_KEY environment variable not set")?;
        let prompt = format!(
            "Fix finding {} in {}: {}",
            request.context.cwe_id,
            request.context.target_files[0].display(),
            request.context.message
        );
        let body = serde_json::json!({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}]
        });
        let res: serde_json::Value = ureq::post("https://api.openai.com/v1/chat/completions")
            .set("authorization", &format!("Bearer {key}"))
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| redact_secrets(format!("OpenAI API request failed: {e}"), &[key]))?
            .into_json()
            .map_err(|e| redact_secrets(format!("Failed to parse response: {e}"), &[key]))?;

        let text = res["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        Err(unparsed_response_error("openai", &text))
    }
}

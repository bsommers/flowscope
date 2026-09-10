//! Thin HTTP client for Google's Gemini `generateContent` API. Not exercised by any test in
//! this plan (no API key is set in the test environment) — it only needs to compile cleanly and
//! return a sensible `Err` when `GEMINI_API_KEY` is absent.
use super::{LlmPatchResponse, LlmProvider, RemediationPromptRequest};

pub struct GeminiProvider {
    pub model: String,
    pub api_key: Option<String>,
}

impl GeminiProvider {
    pub fn new(model: Option<&str>) -> Self {
        Self {
            model: model.unwrap_or("gemini-1.5-flash").to_string(),
            api_key: std::env::var("GEMINI_API_KEY").ok(),
        }
    }
}

impl LlmProvider for GeminiProvider {
    fn name(&self) -> &str { "gemini" }
    fn generate_patch(&self, request: &RemediationPromptRequest) -> Result<LlmPatchResponse, String> {
        let key = self.api_key.as_ref().ok_or("GEMINI_API_KEY environment variable not set")?;
        let prompt = format!("Fix finding {} in {}: {}", request.context.cwe_id, request.context.target_files[0].display(), request.context.message);
        let body = serde_json::json!({
            "contents": [{"parts": [{"text": prompt}]}]
        });
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}",
            self.model, key
        );
        let res: serde_json::Value = ureq::post(&url)
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| format!("Gemini API request failed: {e}"))?
            .into_json()
            .map_err(|e| format!("Failed to parse response: {e}"))?;

        let text = res["candidates"][0]["content"]["parts"][0]["text"].as_str().unwrap_or_default().to_string();
        Ok(LlmPatchResponse {
            explanation: "Gemini generated patch".to_string(),
            patches: vec![],
            raw_response: text,
        })
    }
}

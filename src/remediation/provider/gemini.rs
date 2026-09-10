//! Thin HTTP client for Google's Gemini `generateContent` API. Not exercised by any test in
//! this plan (no API key is set in the test environment) — it only needs to compile cleanly and
//! return a sensible `Err` when `GEMINI_API_KEY` is absent.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, redact_secrets,
    unparsed_response_error,
};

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
    fn name(&self) -> &str {
        "gemini"
    }
    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String> {
        let key = self
            .api_key
            .as_ref()
            .ok_or("GEMINI_API_KEY environment variable not set")?;
        let prompt = format!(
            "Fix finding {} in {}: {}",
            request.context.cwe_id,
            request.context.target_files[0].display(),
            request.context.message
        );
        let body = serde_json::json!({
            "contents": [{"parts": [{"text": prompt}]}]
        });
        // The API key goes in the `x-goog-api-key` HEADER, never the URL's `?key=` query
        // parameter. `ureq` 2.x's `Error::Display` includes the full request URL for both its
        // `Status` and `Transport` variants, so a key in the query string is printed verbatim
        // into stderr/CI logs on any 401/429/network failure — a plaintext credential leak on
        // the most common error paths. Gemini accepts the header form for the same call.
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
            self.model
        );
        let res: serde_json::Value = ureq::post(&url)
            .set("x-goog-api-key", key)
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| redact_secrets(format!("Gemini API request failed: {e}"), &[key]))?
            .into_json()
            .map_err(|e| redact_secrets(format!("Failed to parse response: {e}"), &[key]))?;

        let text = res["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        Err(unparsed_response_error("gemini", &text))
    }
}

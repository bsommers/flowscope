//! Thin HTTP client for Google's Gemini `generateContent` API. Not exercised by any test in
//! this plan (no API key is set in the test environment) — it only needs to compile cleanly and
//! return a sensible `Err` when `GEMINI_API_KEY` is absent.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, build_remediation_prompt,
    parse_llm_patch_response, redact_secrets,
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

pub(crate) fn extract_gemini_response(res: &serde_json::Value) -> Result<LlmPatchResponse, String> {
    let text = res["candidates"]
        .get(0)
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.get(0))
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
        .ok_or_else(|| {
            "Gemini response missing candidates[0].content.parts[0].text string".to_string()
        })?;
    parse_llm_patch_response("gemini", text)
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
        let prompt = build_remediation_prompt(request);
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

        extract_gemini_response(&res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn extracts_gemini_generate_content_response() {
        let payload = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": r#"[{"file": "handler.go", "original_snippet": "exec.Command(cmd)", "replacement_snippet": "exec.Command(\"ls\")", "explanation": "avoid shell injection"}]"#
                    }]
                }
            }]
        });
        let parsed = extract_gemini_response(&payload).expect("should parse Gemini response");
        assert_eq!(parsed.explanation, "avoid shell injection");
        assert_eq!(parsed.patches.len(), 1);
        assert_eq!(parsed.patches[0].file, PathBuf::from("handler.go"));
    }

    #[test]
    fn errors_on_missing_or_invalid_gemini_candidates() {
        let missing = serde_json::json!({"candidates": []});
        assert!(extract_gemini_response(&missing).is_err());

        let invalid = serde_json::json!({
            "candidates": [{"content": {"parts": [{"text": "{}"}]}}]
        });
        assert!(extract_gemini_response(&invalid).is_err());
    }
}

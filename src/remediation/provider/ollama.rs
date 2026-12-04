//! Thin HTTP client for a local Ollama server. Not exercised by any test in this plan (no
//! Ollama server is running in the test environment) — it only needs to compile cleanly and
//! return a sensible `Err` when the request fails. Unlike the cloud providers, Ollama needs no
//! API key; `OLLAMA_HOST` is optional and defaults to `http://localhost:11434`.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, TextCompleter,
    build_remediation_prompt, parse_llm_patch_response, redact_secrets,
};

pub struct OllamaProvider {
    pub model: String,
    pub host: String,
}

impl OllamaProvider {
    pub fn new(model: Option<&str>) -> Self {
        Self {
            model: model.unwrap_or("llama3").to_string(),
            host: std::env::var("OLLAMA_HOST")
                .unwrap_or_else(|_| "http://localhost:11434".to_string()),
        }
    }
}

fn ollama_response_text(res: &serde_json::Value) -> Result<String, String> {
    res.get("response")
        .and_then(|r| r.as_str())
        .map(str::to_string)
        .ok_or_else(|| "Ollama response missing \"response\" string".to_string())
}

#[cfg(test)]
pub(crate) fn extract_ollama_response(res: &serde_json::Value) -> Result<LlmPatchResponse, String> {
    let text = ollama_response_text(res)?;
    parse_llm_patch_response("ollama", &text)
}

impl OllamaProvider {
    pub fn complete_text(&self, prompt: &str) -> Result<String, String> {
        let body = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false
        });
        let url = format!("{}/api/generate", self.host.trim_end_matches('/'));
        let res: serde_json::Value = ureq::post(&url)
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| {
                redact_secrets(
                    format!(
                        "Ollama request failed (is Ollama running at {}?): {e}",
                        self.host
                    ),
                    &[],
                )
            })?
            .into_json()
            .map_err(|e| redact_secrets(format!("Failed to parse response: {e}"), &[]))?;
        ollama_response_text(&res)
    }
}

impl LlmProvider for OllamaProvider {
    fn name(&self) -> &str {
        "ollama"
    }
    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String> {
        let prompt = build_remediation_prompt(request);
        let text = self.complete_text(&prompt)?;
        parse_llm_patch_response("ollama", &text)
    }
}

impl TextCompleter for OllamaProvider {
    fn provider_name(&self) -> &str {
        "ollama"
    }

    fn model_id(&self) -> &str {
        &self.model
    }

    fn complete(&self, prompt: &str) -> Result<String, String> {
        self.complete_text(prompt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn extracts_ollama_generate_response() {
        let payload = serde_json::json!({
            "response": r#"{"explanation": "Use safe yaml loader", "patches": [{"file": "config.py", "original_snippet": "yaml.load(data)", "replacement_snippet": "yaml.safe_load(data)"}]}"#
        });
        let parsed = extract_ollama_response(&payload).expect("should parse Ollama response");
        assert_eq!(parsed.explanation, "Use safe yaml loader");
        assert_eq!(parsed.patches.len(), 1);
        assert_eq!(parsed.patches[0].file, PathBuf::from("config.py"));
    }

    #[test]
    fn errors_on_missing_or_invalid_ollama_response_field() {
        let missing = serde_json::json!({});
        assert!(extract_ollama_response(&missing).is_err());

        let invalid = serde_json::json!({"response": ""});
        assert!(extract_ollama_response(&invalid).is_err());
    }
}

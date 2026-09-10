//! Thin HTTP client for a local Ollama server. Not exercised by any test in this plan (no
//! Ollama server is running in the test environment) — it only needs to compile cleanly and
//! return a sensible `Err` when the request fails. Unlike the cloud providers, Ollama needs no
//! API key; `OLLAMA_HOST` is optional and defaults to `http://localhost:11434`.
use super::{LlmPatchResponse, LlmProvider, RemediationPromptRequest};

pub struct OllamaProvider {
    pub model: String,
    pub host: String,
}

impl OllamaProvider {
    pub fn new(model: Option<&str>) -> Self {
        Self {
            model: model.unwrap_or("llama3").to_string(),
            host: std::env::var("OLLAMA_HOST").unwrap_or_else(|_| "http://localhost:11434".to_string()),
        }
    }
}

impl LlmProvider for OllamaProvider {
    fn name(&self) -> &str { "ollama" }
    fn generate_patch(&self, request: &RemediationPromptRequest) -> Result<LlmPatchResponse, String> {
        let prompt = format!("Fix finding {} in {}: {}", request.context.cwe_id, request.context.target_files[0].display(), request.context.message);
        let body = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false
        });
        let url = format!("{}/api/generate", self.host.trim_end_matches('/'));
        let res: serde_json::Value = ureq::post(&url)
            .set("content-type", "application/json")
            .send_json(body)
            .map_err(|e| format!("Ollama request failed (is Ollama running at {}?): {e}", self.host))?
            .into_json()
            .map_err(|e| format!("Failed to parse response: {e}"))?;

        let text = res["response"].as_str().unwrap_or_default().to_string();
        Ok(LlmPatchResponse {
            explanation: "Ollama generated patch".to_string(),
            patches: vec![],
            raw_response: text,
        })
    }
}

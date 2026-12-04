//! Thin HTTP client for OpenAI's Chat Completions API. Not exercised by any test in this plan
//! (no API key is set in the test environment) — it only needs to compile cleanly and return a
//! sensible `Err` when `OPENAI_API_KEY` is absent.
use super::{
    LlmPatchResponse, LlmProvider, RemediationPromptRequest, TextCompleter,
    build_remediation_prompt, parse_llm_patch_response, redact_secrets,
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

fn openai_message_text(res: &serde_json::Value) -> Result<String, String> {
    res["choices"]
        .get(0)
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .map(str::to_string)
        .ok_or_else(|| "OpenAI response missing choices[0].message.content string".to_string())
}

#[cfg(test)]
pub(crate) fn extract_openai_response(res: &serde_json::Value) -> Result<LlmPatchResponse, String> {
    let text = openai_message_text(res)?;
    parse_llm_patch_response("openai", &text)
}

impl OpenAiProvider {
    pub fn complete_text(&self, prompt: &str) -> Result<String, String> {
        let key = self
            .api_key
            .as_ref()
            .ok_or("OPENAI_API_KEY environment variable not set")?;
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
        openai_message_text(&res).map_err(|e| redact_secrets(e, &[key]))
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
        let prompt = build_remediation_prompt(request);
        let text = self.complete_text(&prompt)?;
        parse_llm_patch_response("openai", &text)
    }
}

impl TextCompleter for OpenAiProvider {
    fn provider_name(&self) -> &str {
        "openai"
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
    fn extracts_raw_and_markdown_fenced_openai_chat_completion_responses() {
        let payload = serde_json::json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": r#"{"explanation": "Parameterized SQL query", "patches": [{"file": "app.py", "original_snippet": "cursor.execute(f\"SELECT {x}\")", "replacement_snippet": "cursor.execute(\"SELECT ?\", (x,))", "explanation": "Use parameter binding"}]}"#
                }
            }]
        });
        let parsed = extract_openai_response(&payload).expect("should parse OpenAI response");
        assert_eq!(parsed.explanation, "Parameterized SQL query");
        assert_eq!(parsed.patches.len(), 1);
        assert_eq!(parsed.patches[0].file, PathBuf::from("app.py"));

        let fenced_payload = serde_json::json!({
            "choices": [{
                "message": {
                    "content": "```json\n[{\"file\": \"app.py\", \"original_snippet\": \"old\", \"replacement_snippet\": \"new\", \"explanation\": \"fix\"}]\n```"
                }
            }]
        });
        let fenced_parsed =
            extract_openai_response(&fenced_payload).expect("should parse fenced OpenAI response");
        assert_eq!(fenced_parsed.patches.len(), 1);
        assert_eq!(fenced_parsed.explanation, "fix");
    }

    #[test]
    fn errors_when_choices_content_is_missing_or_malformed() {
        let empty_choices = serde_json::json!({"choices": []});
        assert!(extract_openai_response(&empty_choices).is_err());

        let bad_json = serde_json::json!({
            "choices": [{"message": {"content": "I cannot fix this code."}}]
        });
        assert!(extract_openai_response(&bad_json).is_err());
    }
}

//! Offline, deterministic `LlmProvider` used by this plan's own tests (Task 2, Task 3's
//! `RemediationCoordinator` tests). Never makes a network call. `custom_responses` lets a test
//! script canned responses; absent those, `generate_patch` falls back to a small set of
//! pattern-matching heuristics keyed on the actual snippet text (never on the CWE id alone), so
//! a fixture that doesn't match a known shape falls through cleanly to a no-patch response
//! rather than panicking.
use super::{
    FilePatchCandidate, LlmPatchResponse, LlmProvider, RemediationPromptRequest, TextCompleter,
};

pub struct MockProvider {
    custom_responses: std::sync::Mutex<Vec<LlmPatchResponse>>,
}

impl MockProvider {
    pub fn new() -> Self {
        Self {
            custom_responses: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn with_responses(responses: Vec<LlmPatchResponse>) -> Self {
        Self {
            custom_responses: std::sync::Mutex::new(responses),
        }
    }
}

impl Default for MockProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmProvider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }

    fn generate_patch(
        &self,
        request: &RemediationPromptRequest,
    ) -> Result<LlmPatchResponse, String> {
        {
            let mut responses = self.custom_responses.lock().unwrap();
            if !responses.is_empty() {
                return Ok(responses.remove(0));
            }
        }

        let target_file = request
            .context
            .target_files
            .first()
            .cloned()
            .unwrap_or_default();
        let snippet = request
            .context
            .code_snippets
            .first()
            .map(|s| s.content.clone())
            .unwrap_or_default();

        if let Some((orig, repl)) = parameterize_sql_fstring(&snippet) {
            return Ok(LlmPatchResponse {
                explanation: "Sanitized query parameters to eliminate injection".to_string(),
                patches: vec![FilePatchCandidate {
                    file: target_file,
                    original_snippet: orig,
                    replacement_snippet: repl,
                    explanation: "Parameterized SQL query".to_string(),
                }],
                raw_response: "Mock patch applied".to_string(),
            });
        }

        Ok(LlmPatchResponse {
            explanation: "No safe automated patch available for this pattern".to_string(),
            patches: vec![],
            raw_response: "Mock: no heuristic match".to_string(),
        })
    }
}

impl TextCompleter for MockProvider {
    fn provider_name(&self) -> &str {
        "mock"
    }

    fn model_id(&self) -> &str {
        "mock"
    }

    fn complete(&self, prompt: &str) -> Result<String, String> {
        if prompt.contains("TASK: SEMANTIC_AUTH_DETECT") {
            if let Some(line) = find_line_matching(prompt, "0o777") {
                return Ok(format!(
                    r#"{{"findings":[{{"cwe_id":"CWE-276","line":{line},"message":"Overly permissive file permissions","rationale":"mock detected 0o777"}}]}}"#
                ));
            }
            return Ok(r#"{"findings":[]}"#.to_string());
        }
        if prompt.contains("TASK: TRIAGE_FP") {
            if prompt.contains("spawn(") && !prompt.contains("shell: true") {
                return Ok(
                    r#"{"verdict":"false_positive","rationale":"mock safe spawn without shell"}"#
                        .to_string(),
                );
            }
            return Ok(
                r#"{"verdict":"true_positive","rationale":"offline mock triage"}"#.to_string(),
            );
        }
        if let Some(call) = first_observed_call(prompt) {
            return Ok(format!(
                r#"{{"rules":[{{"cwe_id":"CWE-089","kind":"sink","call":"{call}","description":"mock mined sink"}}]}}"#
            ));
        }
        Ok(r#"{"verdict":"true_positive","rationale":"offline mock"}"#.to_string())
    }
}

fn find_line_matching(prompt: &str, needle: &str) -> Option<usize> {
    let mut in_slice = false;
    for line in prompt.lines() {
        if line.trim() == "CODE_SLICE:" {
            in_slice = true;
            continue;
        }
        if in_slice
            && line.contains(needle)
            && let Some((num, _)) = line.split_once(':')
            && let Ok(parsed) = num.trim().parse::<usize>()
        {
            return Some(parsed);
        }
    }
    None
}

fn first_observed_call(prompt: &str) -> Option<&str> {
    let mut in_calls = false;
    for line in prompt.lines() {
        let line = line.trim();
        if line == "OBSERVED_CALLS:" {
            in_calls = true;
            continue;
        }
        if !in_calls {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            if !rest.is_empty() && !rest.contains(' ') {
                return Some(rest);
            }
        } else if !line.is_empty() {
            break;
        }
    }
    None
}

// Turns a two-line CWE-089 shape:
//     <indent><var> = f"<sql with one or more {interpolated_var} placeholders>"
//     <indent2>return <receiver>.execute(<var>).fetchall()
// (found anywhere in `snippet`, not necessarily at its start) into a parameterized pair:
//     <indent><var> = "<same sql with each {interpolated_var} replaced by ?>"
//     <indent2>return <receiver>.execute(<var>, (<interpolated_var>,)).fetchall()
// returning `(original_two_lines, replacement_two_lines)`, or `None` if `snippet` doesn't match
// that shape (wrong variable name reused between the two lines, no `{...}` placeholder in the
// f-string, etc.) — deliberately generic over the assigned variable's name, the receiver
// object's name, the table name, and the interpolated variable's name, since real fixtures vary
// all four. Only handles the single-placeholder-variable case, per the brief.
fn parameterize_sql_fstring(snippet: &str) -> Option<(String, String)> {
    let assign_re = regex::Regex::new(r#"(?m)^([ \t]*)(\w+)\s*=\s*f"([^"]*)"[ \t]*$"#).unwrap();
    let assign_caps = assign_re.captures(snippet)?;
    let indent = &assign_caps[1];
    let var = &assign_caps[2];
    let sql = &assign_caps[3];

    let placeholder_re = regex::Regex::new(r"\{(\w+)\}").unwrap();
    let interpolated_var = placeholder_re.captures(sql)?.get(1)?.as_str().to_string();

    let return_re = regex::Regex::new(&format!(
        r"(?m)^([ \t]*)return\s+(\w+)\.execute\({}\)\.fetchall\(\)[ \t]*$",
        regex::escape(var)
    ))
    .unwrap();
    let return_caps = return_re.captures(snippet)?;
    let indent2 = &return_caps[1];
    let receiver = &return_caps[2];

    let original = format!("{}\n{}", &assign_caps[0], &return_caps[0]);

    let parameterized_sql = placeholder_re.replace_all(sql, "?");
    let new_assign_line = format!("{indent}{var} = \"{parameterized_sql}\"");
    let new_return_line =
        format!("{indent2}return {receiver}.execute({var}, ({interpolated_var},)).fetchall()");
    let replacement = format!("{new_assign_line}\n{new_return_line}");

    Some((original, replacement))
}

#[cfg(test)]
mod tests {
    use super::parameterize_sql_fstring;

    #[test]
    fn parameterizes_task1_style_fixture() {
        let snippet = "import sqlite3\n\ndef handle_request(user_input):\n    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    return cursor.execute(query).fetchall()\n";

        let (orig, repl) = parameterize_sql_fstring(snippet).expect("should match");

        assert_eq!(
            orig,
            "    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    return cursor.execute(query).fetchall()"
        );
        assert_eq!(
            repl,
            "    query = \"SELECT * FROM users WHERE name = '?'\"\n    return cursor.execute(query, (user_input,)).fetchall()"
        );
    }

    #[test]
    fn generalizes_to_different_table_and_variable_names() {
        // Different assigned variable name, receiver, table, and interpolated variable than the
        // Task-1-style fixture above, proving the heuristic isn't hardcoded to one literal.
        let snippet = "def lookup(query_input):\n    stmt = f\"SELECT * FROM items WHERE id = '{query_input}'\"\n    return db.execute(stmt).fetchall()\n";

        let (orig, repl) = parameterize_sql_fstring(snippet).expect("should match");

        assert_eq!(
            orig,
            "    stmt = f\"SELECT * FROM items WHERE id = '{query_input}'\"\n    return db.execute(stmt).fetchall()"
        );
        assert_eq!(
            repl,
            "    stmt = \"SELECT * FROM items WHERE id = '?'\"\n    return db.execute(stmt, (query_input,)).fetchall()"
        );
    }

    #[test]
    fn no_match_falls_through_cleanly() {
        let snippet = "def handler(request):\n    return render(request, 'index.html')\n";

        assert!(parameterize_sql_fstring(snippet).is_none());
    }

    #[test]
    fn mismatched_variable_names_between_lines_does_not_match() {
        // The return statement references a different variable than the one assigned — not the
        // shape this heuristic targets.
        let snippet = "    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    return cursor.execute(other_var).fetchall()\n";

        assert!(parameterize_sql_fstring(snippet).is_none());
    }
}

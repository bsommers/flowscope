//! IRIS-style spec mining. The model may only label calls and parameters the
//! IR walk observed. The written YAML stays unloaded until a person removes
//! the unreviewed marker and commits the file into a rule pack.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::remediation::provider::{TextCompleter, strip_markdown_code_fence};
use crate::rules::loader::{MINED_UNREVIEWED_MARKER, is_unreviewed_mined_spec};
use crate::rules::model::{DetectionRule, FrameworkModel, Kind, Pattern};
use crate::rules::schema::{is_valid_cwe_id, is_valid_identifier, validate_framework_model};

use super::cache::{CacheKey, DiskCache};
use super::surface::{LibrarySurface, surface_of_library};

pub struct MineRequest<'a> {
    pub library: &'a Path,
    pub out_dir: &'a Path,
    pub rules_dir: &'a Path,
    pub cache: &'a DiskCache,
    pub completer: &'a dyn TextCompleter,
    pub prompt_version: &'a str,
}

#[derive(Debug)]
pub struct MineOutcome {
    pub path: PathBuf,
    pub cache_key: String,
    pub from_cache: bool,
}

#[derive(Deserialize)]
struct MineResponse {
    rules: Vec<ProposedRule>,
}

#[derive(Deserialize)]
struct ProposedRule {
    cwe_id: String,
    kind: String,
    #[serde(default)]
    call: Option<String>,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default)]
    description: String,
}

pub fn mine_specs(request: &MineRequest<'_>) -> Result<MineOutcome, String> {
    if out_is_inside(request.out_dir, request.rules_dir) {
        return Err(format!(
            "refusing to write a mined spec into the rule pack at {}; choose a separate --out directory",
            request.rules_dir.display()
        ));
    }
    let surface = surface_of_library(request.library)?;
    let key = CacheKey {
        kind: "mine".to_string(),
        finding: "library-spec".to_string(),
        code_context: surface.canonical(),
        model: request.completer.model_id().to_string(),
        prompt_version: request.prompt_version.to_string(),
    };
    let digest = key.digest();
    let path = output_path(request.out_dir, request.library);
    if let Some(body) = request.cache.get(&key)? {
        write_spec(&path, &body)?;
        return Ok(MineOutcome {
            path,
            cache_key: digest,
            from_cache: true,
        });
    }
    let prompt = mining_prompt(&surface, request.prompt_version);
    let raw = request.completer.complete(&prompt)?;
    let (model, _dropped) = rules_from_response(&raw, &surface, request.library)?;
    validate_framework_model(&model, Some(&path)).map_err(|e| e.to_string())?;
    let yaml = serde_yaml::to_string(&model).map_err(|e| e.to_string())?;
    let text = format!(
        "# {MINED_UNREVIEWED_MARKER}\n# provider: {}\n# model: {}\n# prompt-version: {}\n# cache-key: {digest}\n{yaml}",
        request.completer.provider_name(),
        request.completer.model_id(),
        request.prompt_version
    );
    if !is_unreviewed_mined_spec(&text) {
        return Err("mined spec is missing the unreviewed marker".to_string());
    }
    request.cache.put(&key, &text)?;
    write_spec(&path, &text)?;
    Ok(MineOutcome {
        path,
        cache_key: digest,
        from_cache: false,
    })
}

fn mining_prompt(surface: &LibrarySurface, prompt_version: &str) -> String {
    let mut calls = String::new();
    for call in surface.calls.iter().take(200) {
        calls.push_str("- ");
        calls.push_str(call);
        calls.push('\n');
    }
    let mut params = String::new();
    for param in surface.parameters.iter().take(200) {
        params.push_str("- ");
        params.push_str(param);
        params.push('\n');
    }
    format!(
        "TASK: SPEC_MINE\nprompt-version: {prompt_version}\n\
         Propose source, propagator, sanitizer, or sink rules only for the names below.\n\
         OBSERVED_CALLS:\n{calls}\
         OBSERVED_PARAMETERS:\n{params}\
         Respond with JSON only: {{\"rules\":[{{\"cwe_id\":\"CWE-089\",\"kind\":\"sink\",\"call\":\"name\",\"description\":\"...\"}}]}}"
    )
}

fn rules_from_response(
    raw: &str,
    surface: &LibrarySurface,
    library: &Path,
) -> Result<(FrameworkModel, usize), String> {
    let cleaned = strip_markdown_code_fence(raw);
    let parsed: MineResponse = serde_json::from_str(cleaned)
        .map_err(|e| format!("spec-mining response is not the expected JSON: {e}"))?;
    let mut rules = Vec::new();
    let mut dropped = 0usize;
    for proposed in parsed.rules {
        match accept_rule(proposed, surface) {
            Some(rule) => rules.push(rule),
            None => dropped += 1,
        }
    }
    if rules.is_empty() {
        return Err(format!(
            "spec mining kept no rules ({dropped} dropped). A proposal must name an observed call or parameter."
        ));
    }
    let model = FrameworkModel {
        name: model_name(library),
        version: "0.0.0-unreviewed".to_string(),
        framework: "mined".to_string(),
        description: Some(
            "Draft library spec mined from Tree-sitter IR. The rule loader ignores this file until the unreviewed marker is removed and the file is committed to a rule pack.".to_string(),
        ),
        rules,
        invariants: Vec::new(),
        task_queues: None,
    };
    Ok((model, dropped))
}

fn nonempty(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn accept_rule(proposed: ProposedRule, surface: &LibrarySurface) -> Option<DetectionRule> {
    if !is_valid_cwe_id(&proposed.cwe_id) {
        return None;
    }
    let kind = match proposed.kind.to_ascii_lowercase().as_str() {
        "source" => Kind::Source,
        "propagator" => Kind::Propagator,
        "sanitizer" => Kind::Sanitizer,
        "sink" => Kind::Sink,
        _ => return None,
    };
    let call = nonempty(proposed.call);
    let parameter = nonempty(proposed.parameter);
    let pattern = match (call, parameter) {
        (Some(call), None) => {
            if !surface.calls.contains(&call) || !is_valid_identifier(&call) {
                return None;
            }
            Pattern::Call {
                call,
                keyword_args: None,
                receiver_type: None,
            }
        }
        (None, Some(parameter)) => {
            if !surface.parameters.contains(&parameter) || !is_valid_identifier(&parameter) {
                return None;
            }
            Pattern::Parameter { parameter }
        }
        _ => return None,
    };
    let description = proposed.description.replace(['\n', '\r'], " ");
    let description = description.trim();
    let description = if description.is_empty() {
        "mined from observed IR".to_string()
    } else {
        description.to_string()
    };
    Some(DetectionRule {
        cwe_id: proposed.cwe_id,
        kind,
        pattern,
        description,
    })
}

fn model_name(library: &Path) -> String {
    let stem = library
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("library");
    let mut cleaned: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if cleaned.is_empty()
        || !cleaned
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
    {
        cleaned = format!("lib_{cleaned}");
    }
    format!("mined_{cleaned}")
}

fn output_path(out_dir: &Path, library: &Path) -> PathBuf {
    out_dir.join(format!("{}.yaml", model_name(library)))
}

fn write_spec(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("writing {}: {e}", path.display()))
}

fn out_is_inside(out_dir: &Path, rules_dir: &Path) -> bool {
    let out = normalize(out_dir);
    let rules = normalize(rules_dir);
    out == rules || out.starts_with(&rules)
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::remediation::provider::TextCompleter;
    use crate::rules::loader::{discover_and_load_models, load_framework_model_file, load_rules};

    struct Scripted {
        model: String,
        hits: AtomicUsize,
        body: String,
    }

    impl TextCompleter for Scripted {
        fn provider_name(&self) -> &str {
            "scripted"
        }
        fn model_id(&self) -> &str {
            &self.model
        }
        fn complete(&self, _prompt: &str) -> Result<String, String> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(self.body.clone())
        }
    }

    fn library() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("query.py");
        std::fs::write(&path, "def query(user):\n    cursor.execute(user)\n").unwrap();
        (dir, path)
    }

    #[test]
    fn mining_keeps_observed_calls_and_drops_invented_ones() {
        let (lib_dir, library_path) = library();
        let out = tempfile::tempdir().expect("out");
        let cache_dir = tempfile::tempdir().expect("cache");
        let rules = tempfile::tempdir().expect("rules");
        let cache = DiskCache::open(cache_dir.path()).unwrap();
        let completer = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"rules":[
                {"cwe_id":"CWE-089","kind":"sink","call":"cursor.execute","description":"SQL execution"},
                {"cwe_id":"CWE-078","kind":"sink","call":"os.system","description":"invented"}
            ]}"#
            .to_string(),
        };
        let outcome = mine_specs(&MineRequest {
            library: &library_path,
            out_dir: out.path(),
            rules_dir: rules.path(),
            cache: &cache,
            completer: &completer,
            prompt_version: "mine-v1",
        })
        .expect("mine");
        let text = std::fs::read_to_string(&outcome.path).unwrap();
        assert!(text.contains("cursor.execute"));
        assert!(!text.contains("os.system"));
        assert!(text.contains(MINED_UNREVIEWED_MARKER));
        assert!(is_unreviewed_mined_spec(&text));
        assert_eq!(completer.hits.load(Ordering::SeqCst), 1);

        let again = mine_specs(&MineRequest {
            library: &library_path,
            out_dir: out.path(),
            rules_dir: rules.path(),
            cache: &cache,
            completer: &completer,
            prompt_version: "mine-v1",
        })
        .unwrap();
        assert!(again.from_cache);
        assert_eq!(completer.hits.load(Ordering::SeqCst), 1);
        assert_eq!(again.cache_key, outcome.cache_key);

        let changed = Scripted {
            model: "other-model".to_string(),
            hits: AtomicUsize::new(0),
            body: completer.body.clone(),
        };
        let missed = mine_specs(&MineRequest {
            library: &library_path,
            out_dir: out.path(),
            rules_dir: rules.path(),
            cache: &cache,
            completer: &changed,
            prompt_version: "mine-v2",
        })
        .unwrap();
        assert!(!missed.from_cache);
        assert_eq!(changed.hits.load(Ordering::SeqCst), 1);
        let _ = lib_dir;
    }

    #[test]
    fn mining_refuses_to_write_into_the_rule_pack() {
        let (_lib_dir, library_path) = library();
        let rules = tempfile::tempdir().expect("rules");
        let cache_dir = tempfile::tempdir().expect("cache");
        let cache = DiskCache::open(cache_dir.path()).unwrap();
        let completer = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: "{}".to_string(),
        };
        let err = mine_specs(&MineRequest {
            library: &library_path,
            out_dir: rules.path(),
            rules_dir: rules.path(),
            cache: &cache,
            completer: &completer,
            prompt_version: "mine-v1",
        })
        .unwrap_err();
        assert!(err.contains("refusing"));
        assert_eq!(completer.hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_rule_loader_skips_an_unreviewed_mined_spec() {
        let (_lib_dir, library_path) = library();
        let out = tempfile::tempdir().expect("out");
        let cache_dir = tempfile::tempdir().expect("cache");
        let rules = tempfile::tempdir().expect("rules");
        let cache = DiskCache::open(cache_dir.path()).unwrap();
        let completer = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"rules":[{"cwe_id":"CWE-089","kind":"sink","call":"cursor.execute","description":"SQL execution"}]}"#.to_string(),
        };
        let outcome = mine_specs(&MineRequest {
            library: &library_path,
            out_dir: out.path(),
            rules_dir: rules.path(),
            cache: &cache,
            completer: &completer,
            prompt_version: "mine-v1",
        })
        .unwrap();
        let err = load_framework_model_file(&outcome.path).unwrap_err();
        assert!(err.is_unreviewed());

        let pack = rules.path();
        std::fs::write(
            pack.join("cwe-078.yaml"),
            "- cwe_id: CWE-078\n  kind: source\n  pattern:\n    parameter: request.args\n  description: source\n- cwe_id: CWE-078\n  kind: sink\n  pattern:\n    call: os.system\n  description: sink\n",
        )
        .unwrap();
        std::fs::copy(&outcome.path, pack.join("draft.yaml")).unwrap();
        let loaded = load_rules(pack).expect("rules still load");
        assert!(
            loaded
                .rules
                .iter()
                .all(|rule| rule.description != "SQL execution")
        );

        let package = tempfile::tempdir().expect("package");
        let models = package.path().join(".flowscope").join("models");
        std::fs::create_dir_all(&models).unwrap();
        let drafted = models.join("draft.yaml");
        std::fs::copy(&outcome.path, &drafted).unwrap();
        let discovered =
            discover_and_load_models(&[package.path().to_path_buf()], &[], &[]).expect("discover");
        assert!(discovered.iter().all(|model| model.source_path != drafted));

        let reviewed = std::fs::read_to_string(&drafted)
            .unwrap()
            .replace(&format!("# {MINED_UNREVIEWED_MARKER}\n"), "");
        std::fs::write(&drafted, reviewed).unwrap();
        let discovered = discover_and_load_models(&[package.path().to_path_buf()], &[], &[])
            .expect("discover reviewed");
        assert!(discovered.iter().any(|model| model.source_path == drafted));
    }
}

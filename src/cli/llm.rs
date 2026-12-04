//! `flowscope llm` handlers. These are the only CLI paths that call a provider.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::llm::{
    self, DiskCache, MineRequest, SemanticRequest, TriageRequest, semantic_outcome_to_sarif,
};
use crate::remediation::provider::{create_completer, provider_leaves_the_machine};
use crate::sarif::serialize::to_json_string;

use super::args::LlmCommand;

const CONTEXT_CAP: u64 = 32 * 1024;

pub fn run_llm(command: LlmCommand, rules_dir: &Path) -> ExitCode {
    match command {
        LlmCommand::Verdict {
            finding,
            context,
            provider,
            model,
            cache_dir,
        } => run_verdict(
            &finding,
            &context,
            &provider,
            model.as_deref(),
            cache_dir.as_deref(),
        ),
        LlmCommand::Mine {
            library,
            out,
            provider,
            model,
            cache_dir,
        } => run_mine(
            &library,
            &out,
            rules_dir,
            &provider,
            model.as_deref(),
            cache_dir.as_deref(),
        ),
        LlmCommand::Detect {
            paths,
            output,
            provider,
            model,
            cache_dir,
            cwes,
        } => run_detect(
            &paths,
            output.as_deref(),
            &provider,
            model.as_deref(),
            cache_dir.as_deref(),
            cwes.as_deref(),
        ),
        LlmCommand::Triage {
            sarif,
            source_root,
            output,
            provider,
            model,
            cache_dir,
        } => run_triage(
            &sarif,
            &source_root,
            output.as_deref(),
            &provider,
            model.as_deref(),
            cache_dir.as_deref(),
        ),
    }
}

fn run_verdict(
    finding: &str,
    context: &Path,
    provider: &str,
    model: Option<&str>,
    cache_dir: Option<&Path>,
) -> ExitCode {
    let code_context = match read_capped(context) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    note_privacy(provider);
    let completer = match create_completer(provider, model) {
        Ok(completer) => completer,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let cache = match open_cache(cache_dir) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    match llm::request_verdict(
        completer.as_ref(),
        &cache,
        finding,
        &code_context,
        llm::VERDICT_PROMPT_VERSION,
    ) {
        Ok(verdict) => {
            match serde_json::to_string(&serde_json::json!({
                "verdict": verdict.label,
                "rationale": verdict.rationale,
                "model": verdict.model,
                "prompt_version": verdict.prompt_version,
                "cache_key": verdict.cache_key,
                "from_cache": verdict.from_cache,
            })) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(2)
                }
            }
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn run_mine(
    library: &Path,
    out: &Path,
    rules_dir: &Path,
    provider: &str,
    model: Option<&str>,
    cache_dir: Option<&Path>,
) -> ExitCode {
    note_privacy(provider);
    let completer = match create_completer(provider, model) {
        Ok(completer) => completer,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let cache = match open_cache(cache_dir) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let request = MineRequest {
        library,
        out_dir: out,
        rules_dir,
        cache: &cache,
        completer: completer.as_ref(),
        prompt_version: llm::MINE_PROMPT_VERSION,
    };
    match llm::mine_specs(&request) {
        Ok(outcome) => {
            println!("{}", outcome.path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn run_detect(
    paths: &[PathBuf],
    output: Option<&Path>,
    provider: &str,
    model: Option<&str>,
    cache_dir: Option<&Path>,
    cwes_raw: Option<&str>,
) -> ExitCode {
    let cwes = cwes_raw.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    });
    note_privacy(provider);
    let completer = match create_completer(provider, model) {
        Ok(completer) => completer,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let cache = match open_cache(cache_dir) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let req = SemanticRequest {
        paths,
        completer: completer.as_ref(),
        cache: &cache,
        prompt_version: llm::SEMANTIC_PROMPT_VERSION,
        cwes: cwes.as_deref(),
    };
    let outcome = match llm::detect_semantic_auth(&req) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let doc = semantic_outcome_to_sarif(&outcome, env!("CARGO_PKG_VERSION"));
    let json = match to_json_string(&doc) {
        Ok(json) => json,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    write_json_output(&json, output)
}

fn run_triage(
    sarif_path: &Path,
    source_root: &Path,
    output: Option<&Path>,
    provider: &str,
    model: Option<&str>,
    cache_dir: Option<&Path>,
) -> ExitCode {
    let raw_sarif = match fs::read_to_string(sarif_path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("error: reading {}: {error}", sarif_path.display());
            return ExitCode::from(2);
        }
    };
    let sarif_doc: serde_json::Value = match serde_json::from_str(&raw_sarif) {
        Ok(doc) => doc,
        Err(error) => {
            eprintln!("error: parsing {}: {error}", sarif_path.display());
            return ExitCode::from(2);
        }
    };
    note_privacy(provider);
    let completer = match create_completer(provider, model) {
        Ok(completer) => completer,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let cache = match open_cache(cache_dir) {
        Ok(cache) => cache,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let req = TriageRequest {
        sarif_doc: &sarif_doc,
        source_root,
        completer: completer.as_ref(),
        cache: &cache,
        prompt_version: llm::TRIAGE_PROMPT_VERSION,
    };
    let outcome = match llm::triage_sarif(&req) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let json = match serde_json::to_string_pretty(&outcome.sarif_doc) {
        Ok(json) => json,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    write_json_output(&json, output)
}

fn write_json_output(json: &str, output: Option<&Path>) -> ExitCode {
    match output {
        Some(path) => {
            if let Err(error) = fs::write(path, format!("{json}\n")) {
                eprintln!("error: writing {}: {error}", path.display());
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        None => {
            println!("{json}");
            ExitCode::SUCCESS
        }
    }
}

fn open_cache(cache_dir: Option<&Path>) -> Result<DiskCache, String> {
    match cache_dir {
        Some(dir) => DiskCache::open(dir),
        None => DiskCache::from_env(),
    }
}

fn note_privacy(provider: &str) {
    if provider_leaves_the_machine(provider) {
        eprintln!(
            "warning: provider '{provider}' sends the finding and code context to a hosted API"
        );
    }
}

fn read_capped(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(CONTEXT_CAP)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    String::from_utf8(buf).map_err(|e| format!("{} is not utf-8: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::ExitCode;

    use clap::Parser;

    use super::super::args::{Cli, Command, LlmCommand};
    use super::run_llm;

    #[test]
    fn scan_does_not_enable_the_llm_layer() {
        let cli = Cli::try_parse_from(["flowscope", "--no-banner", "scan", "app.py"]).unwrap();
        assert!(!matches!(cli.command, Command::Llm { .. }));
    }

    #[test]
    fn llm_verdict_defaults_to_local_ollama() {
        let cli = Cli::try_parse_from([
            "flowscope",
            "llm",
            "verdict",
            "--finding",
            "CWE-089:app.py:3",
            "--context",
            "app.py",
        ])
        .unwrap();
        match cli.command {
            Command::Llm {
                command: LlmCommand::Verdict { provider, .. },
            } => assert_eq!(provider, "ollama"),
            other => panic!("expected llm verdict, got {other:?}"),
        }
    }

    #[test]
    fn the_default_config_is_off() {
        assert!(!crate::llm::LlmConfig::default().enabled);
    }

    #[test]
    fn llm_detect_and_triage_default_to_local_ollama_and_run_offline_with_mock() {
        let detect_cli = Cli::try_parse_from(["flowscope", "llm", "detect", "app.py"]).unwrap();
        match detect_cli.command {
            Command::Llm {
                command: LlmCommand::Detect { provider, .. },
            } => assert_eq!(provider, "ollama"),
            other => panic!("expected llm detect, got {other:?}"),
        }

        let triage_cli =
            Cli::try_parse_from(["flowscope", "llm", "triage", "--sarif", "out.sarif"]).unwrap();
        match triage_cli.command {
            Command::Llm {
                command: LlmCommand::Triage { provider, .. },
            } => assert_eq!(provider, "ollama"),
            other => panic!("expected llm triage, got {other:?}"),
        }

        let dir = tempfile::tempdir().unwrap();
        let py = dir.path().join("perms.py");
        fs::write(&py, "import os\ndef f(p):\n    os.chmod(p, 0o777)\n").unwrap();
        let cache_dir = dir.path().join("cache");
        let detect_out = dir.path().join("detect.sarif.json");
        assert_eq!(
            run_llm(
                LlmCommand::Detect {
                    paths: vec![py.clone()],
                    output: Some(detect_out.clone()),
                    provider: "mock".to_string(),
                    model: None,
                    cache_dir: Some(cache_dir.clone()),
                    cwes: None,
                },
                Path::new("rules/python"),
            ),
            ExitCode::SUCCESS
        );
        let detect_doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&detect_out).unwrap()).unwrap();
        let detect_results = detect_doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(detect_results.len(), 1);
        assert_eq!(detect_results[0]["ruleId"], "CWE-276");

        let triage_out = dir.path().join("triaged.sarif.json");
        assert_eq!(
            run_llm(
                LlmCommand::Triage {
                    sarif: detect_out,
                    source_root: dir.path().to_path_buf(),
                    output: Some(triage_out.clone()),
                    provider: "mock".to_string(),
                    model: None,
                    cache_dir: Some(cache_dir),
                },
                Path::new("rules/python"),
            ),
            ExitCode::SUCCESS
        );
        let triage_doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&triage_out).unwrap()).unwrap();
        let triaged = triage_doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(triaged.len(), 1);
        assert!(triaged[0]["properties"]["flowscope.llmTriage"]["cacheKey"].is_string());
    }
}

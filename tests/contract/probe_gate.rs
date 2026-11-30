//! FRONT-01 / BASE-03 probe CI gate: scans every probe file under
//! `tests/fixtures/probes/<language>/` one file at a time, applies the D-05
//! detection rule (CWE-078 in the probe file with >= 2 codeFlow steps), and
//! enforces the zero-tolerance ratchet against `tests/fixtures/probes/baseline.json`.
#[path = "../common/mod.rs"]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

const EXPECTED_RULE: &str = "CWE-078";

#[derive(Debug, Deserialize)]
struct ProbeBaseline {
    version: u32,
    expected_rule: String,
    languages: BTreeMap<String, LanguageBaseline>,
}

#[derive(Debug, Deserialize)]
struct LanguageBaseline {
    total: usize,
    detected: usize,
    probes: BTreeMap<String, bool>,
}

fn lang_extension(language: &str) -> Option<&'static str> {
    match language {
        "python" => Some("py"),
        "javascript" => Some("js"),
        "go" => Some("go"),
        _ => None,
    }
}

fn baseline_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("FLOWSCOPE_PROBE_BASELINE")
        && !override_path.trim().is_empty()
    {
        return PathBuf::from(override_path);
    }
    common::repo_root().join("tests/fixtures/probes/baseline.json")
}

/// D-05 detection rule: true iff some finding in `runs[0].results` has
/// `ruleId == "CWE-078"`, primary location `artifactLocation.uri` ending with
/// `probe_file_name`, and `codeFlows[0].threadFlows[0].locations` of length >= 2.
fn probe_detected(sarif: &Value, probe_file_name: &str) -> bool {
    let Some(results) = sarif["runs"][0]["results"].as_array() else {
        return false;
    };
    results.iter().any(|r| {
        if r["ruleId"].as_str() != Some(EXPECTED_RULE) {
            return false;
        }
        let uri_ok = r["locations"]
            .as_array()
            .and_then(|locs| locs.first())
            .and_then(|loc| loc["physicalLocation"]["artifactLocation"]["uri"].as_str())
            .and_then(|uri| Path::new(uri).file_name())
            .and_then(|name| name.to_str())
            == Some(probe_file_name);
        if !uri_ok {
            return false;
        }
        let steps = r["codeFlows"]
            .as_array()
            .and_then(|cfs| cfs.first())
            .and_then(|cf| cf["threadFlows"].as_array())
            .and_then(|tfs| tfs.first())
            .and_then(|tf| tf["locations"].as_array())
            .map(|locs| locs.len())
            .unwrap_or(0);
        steps >= 2
    })
}

fn list_probe_files(lang_dir: &Path, ext: &str) -> Vec<(String, PathBuf)> {
    let mut entries: Vec<(String, PathBuf)> = fs::read_dir(lang_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", lang_dir.display()))
        .filter_map(|res| {
            let entry = res.ok()?;
            let path = entry.path();
            if !path.is_file() {
                return None;
            }
            if path.extension().and_then(|s| s.to_str()) != Some(ext) {
                return None;
            }
            let name = path.file_name()?.to_str()?.to_string();
            Some((name, path))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

fn scan_language(lang_dir: &Path, ext: &str) -> BTreeMap<String, bool> {
    let mut results = BTreeMap::new();
    for (name, path) in list_probe_files(lang_dir, ext) {
        let outcome = common::run_scan(&[path.as_path()]);
        results.insert(name.clone(), probe_detected(&outcome.sarif, &name));
    }
    results
}

#[test]
fn probe_gate_no_language_regresses() {
    let probes_root = common::repo_root().join("tests/fixtures/probes");
    let bl_path = baseline_path();
    let bl_raw = fs::read_to_string(&bl_path)
        .unwrap_or_else(|e| panic!("failed to read baseline {}: {e}", bl_path.display()));
    let baseline: ProbeBaseline = serde_json::from_str(&bl_raw)
        .unwrap_or_else(|e| panic!("failed to parse baseline {}: {e}", bl_path.display()));

    assert_eq!(baseline.version, 1, "unexpected baseline version");
    assert_eq!(
        baseline.expected_rule, EXPECTED_RULE,
        "unexpected baseline expected_rule"
    );

    let mut disk_langs: BTreeSet<String> = BTreeSet::new();
    for entry in fs::read_dir(&probes_root)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", probes_root.display()))
    {
        let entry = entry.expect("read_dir entry");
        let path = entry.path();
        if path.is_dir()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
        {
            disk_langs.insert(name.to_string());
        }
    }

    let mut failures: Vec<String> = Vec::new();
    let baseline_langs: BTreeSet<String> = baseline.languages.keys().cloned().collect();

    for lang in disk_langs.difference(&baseline_langs) {
        failures.push(format!(
            "probe gate shape error: directory tests/fixtures/probes/{lang} has no baseline entry"
        ));
    }
    for lang in baseline_langs.difference(&disk_langs) {
        failures.push(format!(
            "probe gate shape error: baseline language {lang} has no directory under tests/fixtures/probes/"
        ));
    }

    for lang in disk_langs.intersection(&baseline_langs) {
        let Some(ext) = lang_extension(lang) else {
            failures.push(format!(
                "probe gate shape error: unsupported probe language directory {lang}"
            ));
            continue;
        };
        let lang_dir = probes_root.join(lang);
        let bl = &baseline.languages[lang];
        let scanned = scan_language(&lang_dir, ext);

        let disk_names: BTreeSet<String> = scanned.keys().cloned().collect();
        let bl_names: BTreeSet<String> = bl.probes.keys().cloned().collect();
        if disk_names != bl_names {
            let extra: Vec<_> = disk_names.difference(&bl_names).cloned().collect();
            let missing: Vec<_> = bl_names.difference(&disk_names).cloned().collect();
            failures.push(format!(
                "probe gate shape error for {lang}: probe set differs from baseline (on-disk extra={extra:?}, missing={missing:?})"
            ));
            continue;
        }
        if bl.total != scanned.len() {
            failures.push(format!(
                "probe gate shape error for {lang}: baseline total {} != on-disk count {}",
                bl.total,
                scanned.len()
            ));
        }

        let detected = scanned.values().filter(|&&v| v).count();
        if detected < bl.detected {
            let flipped: Vec<String> = bl
                .probes
                .iter()
                .filter(|(k, was)| **was && !scanned.get(*k).copied().unwrap_or(false))
                .map(|(k, _)| k.clone())
                .collect();
            failures.push(format!(
                "probe gate regression: {lang} detected {detected}/{} < baseline {} (flipped true->false: {flipped:?})",
                scanned.len(),
                bl.detected
            ));
        } else if detected > bl.detected {
            eprintln!(
                "probe gate: baseline is stale for {lang}: detects {detected} > baseline {}; ratchet with python3 eval/harness.py probes --update-baseline and commit",
                bl.detected
            );
        }
    }

    if !failures.is_empty() {
        panic!("{}", failures.join("\n"));
    }
}

#[test]
fn probe_layout_matches_documented_counts() {
    let probes_root = common::repo_root().join("tests/fixtures/probes");
    let expected = [("python", "py", 24usize), ("javascript", "js", 20), ("go", "go", 16)];
    for (lang, ext, count) in expected {
        let dir = probes_root.join(lang);
        let actual = list_probe_files(&dir, ext).len();
        assert_eq!(
            actual, count,
            "documented probe layout requires {count} {lang} probes in {}, found {actual}",
            dir.display()
        );
    }
}

#[cfg(test)]
mod unit_tests {
    use super::probe_detected;
    use serde_json::json;

    fn sarif_with(rule_id: &str, uri: &str, steps: Option<usize>) -> serde_json::Value {
        let mut result = json!({
            "ruleId": rule_id,
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": 10 }
                }
            }]
        });
        if let Some(n) = steps {
            let locs: Vec<_> = (0..n)
                .map(|i| json!({ "location": { "physicalLocation": { "region": { "startLine": i + 1 } } } }))
                .collect();
            result["codeFlows"] = json!([{ "threadFlows": [{ "locations": locs }] }]);
        }
        json!({ "runs": [{ "results": [result] }] })
    }

    #[test]
    fn accepts_cwe078_in_named_file_with_two_step_flow() {
        let sarif = sarif_with("CWE-078", "tests/fixtures/probes/python/p01_control_concat.py", Some(2));
        assert!(probe_detected(&sarif, "p01_control_concat.py"));
    }

    #[test]
    fn rejects_finding_with_no_code_flows() {
        let sarif = sarif_with("CWE-078", "p01_control_concat.py", None);
        assert!(!probe_detected(&sarif, "p01_control_concat.py"));
    }

    #[test]
    fn rejects_one_step_flow() {
        let sarif = sarif_with("CWE-078", "p01_control_concat.py", Some(1));
        assert!(!probe_detected(&sarif, "p01_control_concat.py"));
    }

    #[test]
    fn rejects_other_cwe() {
        let sarif = sarif_with("CWE-089", "p01_control_concat.py", Some(3));
        assert!(!probe_detected(&sarif, "p01_control_concat.py"));
    }

    #[test]
    fn rejects_same_cwe_in_different_file() {
        let sarif = sarif_with("CWE-078", "tests/fixtures/probes/python/other.py", Some(3));
        assert!(!probe_detected(&sarif, "p01_control_concat.py"));
    }
}

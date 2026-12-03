//! research.md #8: Phase 0's "baseline pattern parity" sanity floor, satisfied concurrently by
//! this feature rather than as a separate shipped phase — scan the synth Python corpus and
//! confirm recall meets or exceeds the published Semgrep/Bandit/gosec baseline (3-19%, per
//! synth's `docs/SCANNER_COMPARISON.md`). This is a sanity floor, not the feature's real
//! evaluation bar (SC-002 explicitly defers that to a dedicated evaluation-methodology
//! feature against a held-out set).
use std::path::Path;
use std::process::Command;

#[test]
fn recall_against_synth_gold_meets_the_published_baseline_floor() {
    let synth_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/synth");
    if !synth_dir.join("tools/evaluate_scanner.py").exists() {
        eprintln!(
            "skipping phase0_smoke: external synth runner not found (run 'git clone https://github.com/bsommers/synth tests/fixtures/synth' to run this test)"
        );
        return;
    }
    let exe = env!("CARGO_BIN_EXE_flowscope");

    let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/python");
    let scan_output = Command::new(exe)
        .current_dir(&synth_dir)
        .env("FLOWSCOPE_RULES_DIR", &rules_dir)
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .arg("corpus/python")
        .output()
        .expect("failed to run flowscope");
    assert!(
        scan_output.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan_output.stderr)
    );

    let scanner_sarif_path = std::env::temp_dir().join("flowscope-phase0-smoke.sarif.json");
    std::fs::write(&scanner_sarif_path, &scan_output.stdout)
        .expect("failed to write scanner SARIF output");

    let eval_output = Command::new("python3")
        .current_dir(&synth_dir)
        .arg("tools/evaluate_scanner.py")
        .arg("--gold")
        .arg("corpus/python/gold.sarif.json")
        .arg("--scanner")
        .arg(&scanner_sarif_path)
        .output()
        .expect("failed to run synth's evaluate_scanner.py (requires python3)");

    assert!(
        eval_output.status.success(),
        "evaluate_scanner.py failed: {}",
        String::from_utf8_lossy(&eval_output.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&eval_output.stdout).expect("evaluate_scanner.py should print JSON");
    let recall = report["metrics"]["Recall"]
        .as_f64()
        .expect("expected a Recall metric");

    // The lowest of the three published baselines (Bandit/Semgrep/gosec: 3-19% recall,
    // docs/SCANNER_COMPARISON.md). This is a floor, not a target — see research.md #9.
    assert!(
        recall >= 0.03,
        "expected recall >= published baseline floor (3%), got {recall}: {report}"
    );
}

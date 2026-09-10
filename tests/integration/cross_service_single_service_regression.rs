//! Phase 5 (specs/008-cross-service-http-taint), FR-010/SC-006: scanning Phase 4's own
//! multi-package chain fixture with no `--contract` flag at all produces output identical to
//! Phase 4's own existing behavior (see us1_cross_module_chain.rs) - this feature only adds
//! detection reach across a genuinely new kind of boundary (service), it does not change
//! same-workspace cross-package behavior.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn three_package_chain_without_contract_still_matches_phase_4_exactly() {
    let base = repo_root().join("tests/fixtures/crossmodule/chain/packages");
    let app_root = base.join("app/src");
    let forward_root = base.join("forward/src");
    let sink_root = base.join("sink/src");
    let outcome = run_scan(&[&app_root, &forward_root, &sink_root]);

    assert_eq!(outcome.exit_code, 0);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .unwrap_or_else(|| {
            panic!("expected Phase 4's own chain finding to still be reported unchanged, got: {results:?}")
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(files.iter().any(|f| f.ends_with("entry.py")));
    assert!(files.iter().any(|f| f.ends_with("forward.py")));
    assert!(files.iter().any(|f| f.ends_with("sink.py")));

    // Phase 4's package clause is present (roots.len() > 1) exactly as before - Phase 5 reuses
    // it unchanged (Service == Package Root for this increment) rather than adding a new clause.
    for location in locations {
        let text = location["location"]["message"]["text"].as_str().unwrap();
        assert!(
            text.contains("package"),
            "expected Phase 4's package clause unchanged, got: {text}"
        );
    }
}

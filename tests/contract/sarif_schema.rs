//! FR-005: output is a single, schema-shaped SARIF v2.1.0 document.
//!
//! This is a hand-written structural check against the subset of the SARIF v2.1.0 shape this
//! feature populates (`contracts/cli-interface.md`) — not full validation against the
//! downloaded official JSON Schema (which would need a real `jsonschema`-style dependency and
//! a vendored ~1500-line schema file for Phase 1's actual value). Disclosed here rather than
//! calling this "full schema validation" it isn't.
#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

#[test]
fn output_matches_the_sarif_v2_1_0_shape_this_feature_populates() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);
    let doc = &outcome.sarif;

    assert_eq!(doc["version"], "2.1.0");
    assert!(
        doc["$schema"]
            .as_str()
            .unwrap()
            .contains("sarif-schema-2.1.0")
    );
    assert!(doc["runs"].is_array());

    let run = &doc["runs"][0];
    assert!(run["tool"]["driver"]["name"].as_str().unwrap() == "taintscope");
    assert!(run["tool"]["driver"]["version"].is_string());
    assert!(run["tool"]["driver"]["rules"].is_array());

    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        assert!(result["ruleId"].is_string());
        assert!(result["message"]["text"].is_string());
        let locations = result["locations"].as_array().unwrap();
        assert!(!locations.is_empty());
        for loc in locations {
            assert!(loc["physicalLocation"]["artifactLocation"]["uri"].is_string());
            assert!(loc["physicalLocation"]["region"]["startLine"].is_u64());
        }
    }
}

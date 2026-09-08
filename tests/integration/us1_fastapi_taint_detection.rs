//! Phase 6 (specs/011-framework-models-and-guard-invariants), User Story 1:
//! Detect taint originating from FastAPI request bodies and parameter annotations flowing to sinks.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn fastapi_body_parameter_taint_flows_to_command_injection_sink() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_fastapi_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("api.py");
    let code = r#"
from fastapi import FastAPI, Body
import os

app = FastAPI()

@app.post("/execute")
def execute_command(cmd: str = Body(...)):
    os.system(cmd)
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for FastAPI Body parameter to os.system sink, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results.iter().find(|r| r["ruleId"] == "CWE-078").unwrap();
    assert_eq!(finding["level"], "error");

    let _ = fs::remove_dir_all(&temp_dir);
}

# GitHub PR Security Remediation Generator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the `flowscope pr` command to automatically generate comprehensive GitHub Pull Requests containing verified vulnerability remediations, multi-step taint dataflow provenance traces, authoritative citations (MITRE CWE/CAPEC/ATT&CK/ATLAS/Flowscope), regression unit tests, and batch `gh` scripts.

**Architecture:** Add a new `flowscope pr` CLI command in `src/cli/args.rs` and a coordinator in `src/report/pr.rs`. The engine scans local or remote git targets, generates verified AST/AI patches, renders GFM Pull Request bodies with taxonomy citations and unit test guides, and dispatches via direct `gh`/API execution, standalone bash script (`gh_pr.sh`), or dry-run file exports.

**Tech Stack:** Rust (1.80+), `clap` 4, `serde_json`, Tree-Sitter IR, Git CLI / GitHub CLI (`gh`).

## Global Constraints
- Pure-Rust implementation with zero mandatory external runtime dependencies.
- Sub-second execution budget preserved.
- 100% SARIF `codeFlows` provenance traces rendered into GFM tables.
- Relative path hygiene across all documentation updates.
- 100% test pass rate with 0 `clippy` warnings (`cargo clippy --all-targets -- -D warnings`).

---

### Task 1: CLI Interface & Argument Parsing (`Command::Pr`)

**Files:**
- Modify: `src/cli/args.rs`
- Test: `tests/contract/test_cli_contracts.rs` or `tests/integration/test_pr_generation.rs`

**Interfaces:**
- Produces: `Command::Pr` enum variant with all CLI flags in `src/cli/args.rs`.

- [ ] **Step 1: Write the failing test for `flowscope pr` CLI parsing**

```rust
#[test]
fn test_cli_pr_args_parsing() {
    use clap::Parser;
    use flowscope::cli::args::{Cli, Command};
    use std::path::PathBuf;

    let args = vec![
        "flowscope",
        "pr",
        ".",
        "--dry-run",
        "--script",
        "gh_pr.sh",
        "-o",
        "pr_out",
        "--per-finding",
        "--cwe",
        "CWE-089",
    ];
    let cli = Cli::try_parse_from(args).expect("CLI should parse pr arguments");
    match cli.command {
        Command::Pr {
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        } => {
            assert_eq!(target, PathBuf::from("."));
            assert_eq!(output_dir, Some(PathBuf::from("pr_out")));
            assert_eq!(script, Some(PathBuf::from("gh_pr.sh")));
            assert!(dry_run);
            assert!(per_finding);
            assert_eq!(cwe, Some("CWE-089".to_string()));
            assert_eq!(branch_prefix, "flowscope/fix-");
            assert_eq!(base_branch, None);
            assert!(!ai);
            assert_eq!(provider, None);
            assert_eq!(model, None);
        }
        _ => panic!("Expected Command::Pr"),
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_pr_generation test_cli_pr_args_parsing`  
Expected: FAIL with `variant Pr not found in Command`

- [ ] **Step 3: Implement `Command::Pr` in `src/cli/args.rs`**

Add `Command::Pr` variant with `target`, `output_dir`, `script`, `create_pr`, `dry_run`, `per_finding`, `cwe`, `branch_prefix`, `base_branch`, `ai`, `provider`, `model`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_pr_generation test_cli_pr_args_parsing`  
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/cli/args.rs tests/integration/test_pr_generation.rs
git commit -m "feat(cli): add flowscope pr command argument definitions"
```

---

### Task 2: PR Markdown Generator & Taxonomy Citation Engine

**Files:**
- Create: `src/report/pr.rs`
- Modify: `src/report/mod.rs`
- Test: `tests/integration/test_pr_generation.rs`

**Interfaces:**
- Consumes: `sarif::SarifReport`, `rules/mappings/mitre.json`, `RemediationPatch`
- Produces: `pr::generate_pr_markdown(finding: &FindingSummary, patch: &str, lang: Language) -> String`

- [ ] **Step 1: Write the failing test for PR Markdown formatting**

```rust
#[test]
fn test_generate_pr_markdown_structure_and_citations() {
    use flowscope::report::pr::{generate_pr_markdown, FindingDetail};

    let detail = FindingDetail {
        cwe_id: "CWE-089".to_string(),
        cwe_name: "SQL Injection".to_string(),
        severity: "CRITICAL".to_string(),
        file_path: "app.py".to_string(),
        sink_line: 42,
        source_line: 10,
        flow_steps: vec![
            ("SOURCE", "app.py:10", "cmd = request.args.get('q')"),
            ("PROPAGATE", "app.py:25", "query = f'SELECT * FROM users WHERE name={cmd}'"),
            ("SINK", "app.py:42", "cursor.execute(query)"),
        ],
        remediation_diff: "--- a/app.py\n+++ b/app.py\n@@ -42,1 +42,1 @@\n-cursor.execute(query)\n+cursor.execute('SELECT * FROM users WHERE name=%s', (cmd,))".to_string(),
        language: "python".to_string(),
    };

    let md = generate_pr_markdown(&detail);
    assert!(md.contains("# 🛡️ [Security Fix] Resolve SQL Injection (CWE-089)"));
    assert!(md.contains("https://cwe.mitre.org/data/definitions/89.html"));
    assert!(md.contains("https://capec.mitre.org/data/definitions/66.html"));
    assert!(md.contains("https://attack.mitre.org/techniques/T1190/"));
    assert!(md.contains("https://github.com/nonontic/flowscope"));
    assert!(md.contains("```diff"));
    assert!(md.contains("### A. Static SAST Verification (Flowscope)"));
    assert!(md.contains("### B. Automated Unit Test Guide"));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_pr_generation test_generate_pr_markdown_structure_and_citations`  
Expected: FAIL with `unresolved module pr`

- [ ] **Step 3: Implement `src/report/pr.rs` with markdown builder & citation lookup**

Implement `FindingDetail`, `generate_pr_markdown`, taxonomy resolvers for CWE/CAPEC/ATT&CK/ATLAS/OWASP, and automated unit test templates for Python, JS/TS, and Go.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_pr_generation test_generate_pr_markdown_structure_and_citations`  
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/report/pr.rs src/report/mod.rs tests/integration/test_pr_generation.rs
git commit -m "feat(report): implement PR markdown synthesis and citation engine"
```

---

### Task 3: Batch Shell Script (`gh_pr.sh`) Generator & Git Dispatcher

**Files:**
- Modify: `src/report/pr.rs`
- Test: `tests/integration/test_pr_generation.rs`

**Interfaces:**
- Consumes: `FindingDetail`, `pr_markdown`, `branch_name`, `base_branch`
- Produces: `pr::generate_gh_script(pr_plan: &PrPlan) -> String`, `pr::execute_git_dispatch(pr_plan: &PrPlan) -> Result<String>`

- [ ] **Step 1: Write the failing test for `gh_pr.sh` emission**

```rust
#[test]
fn test_generate_gh_script_emission() {
    use flowscope::report::pr::{generate_gh_script, PrPlan};

    let plan = PrPlan {
        branch_name: "flowscope/fix-cwe-089-sql-injection".to_string(),
        base_branch: "main".to_string(),
        pr_title: "🛡️ [Security Fix] Resolve CWE-089 SQL Injection".to_string(),
        commit_message: "fix(security): resolve CWE-089 SQL injection via Flowscope SAST".to_string(),
        pr_markdown: "# PR Body".to_string(),
        patch_content: "--- a/app.py\n+++ b/app.py\n".to_string(),
    };

    let script = generate_gh_script(&plan);
    assert!(script.starts_with("#!/usr/bin/env bash"));
    assert!(script.contains("git checkout -b \"flowscope/fix-cwe-089-sql-injection\""));
    assert!(script.contains("git apply << 'EOF'"));
    assert!(script.contains("git commit -m \"fix(security): resolve CWE-089 SQL injection via Flowscope SAST\""));
    assert!(script.contains("gh pr create"));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_pr_generation test_generate_gh_script_emission`  
Expected: FAIL with `cannot find function generate_gh_script`

- [ ] **Step 3: Implement `generate_gh_script` and Git dispatch executor in `src/report/pr.rs`**

Implement POSIX script builder with proper heredoc escaping and `execute_git_dispatch` executing local branch creation and `gh pr create` invocation.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_pr_generation test_generate_gh_script_emission`  
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/report/pr.rs tests/integration/test_pr_generation.rs
git commit -m "feat(pr): implement gh_pr.sh batch script generator and dispatcher"
```

---

### Task 4: CLI Handler & End-to-End Orchestration (`flowscope pr`)

**Files:**
- Modify: `src/cli/mod.rs`
- Test: `tests/integration/test_pr_generation.rs`

**Interfaces:**
- Consumes: `Command::Pr` arguments, `scan_paths_internal`, `generate_remediation_patches`
- Produces: `handle_pr` execution path returning exit code 0 on success.

- [ ] **Step 1: Write integration test for end-to-end `flowscope pr` CLI execution**

```rust
#[test]
fn test_e2e_pr_command_dry_run() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln.py");
    fs::write(
        &src_file,
        r#"
import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let out_dir = dir.path().join("pr_output");

    // Execute flowscope pr
    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--script".to_string(),
        out_dir.join("gh_pr.sh").to_str().unwrap().to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    assert!(out_dir.join("PULL_REQUEST.md").exists());
    assert!(out_dir.join("remediation.patch").exists());
    assert!(out_dir.join("gh_pr.sh").exists());

    let md = fs::read_to_string(out_dir.join("PULL_REQUEST.md")).unwrap();
    assert!(md.contains("CWE-078"));
    assert!(md.contains("Command Injection"));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_pr_generation test_e2e_pr_command_dry_run`  
Expected: FAIL with `unhandled Command::Pr`

- [ ] **Step 3: Implement `handle_pr` in `src/cli/mod.rs`**

Orchestrate: target discovery / git clone sandbox -> scan -> patch generation -> sandbox re-verification -> PR markdown synthesis -> script / direct dispatch / dry-run output.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_pr_generation test_e2e_pr_command_dry_run`  
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/cli/mod.rs tests/integration/test_pr_generation.rs
git commit -m "feat(pr): wire flowscope pr CLI command handler and pipeline"
```

---

### Task 5: Documentation Refresh & Continuous Sync

**Files:**
- Modify: `README.md`
- Modify: `docs/CLI_REFERENCE.md`
- Modify: `docs/RELEASE_NOTES.md`
- Modify: `docs/CHANGELOG.md`
- Modify: `docs/BACKLOG.md`
- Modify: `docs/INTEGRATIONS.md`
- Modify: `docs/flowscope-one-pager.md`

- [ ] **Step 1: Update `README.md`**
Add `flowscope pr` to Quickstart, CLI commands summary, and capabilities.

- [ ] **Step 2: Update `docs/CLI_REFERENCE.md`**
Add dedicated `flowscope pr` section with options, defaults, examples, and exit codes.

- [ ] **Step 3: Update `docs/RELEASE_NOTES.md` and `docs/CHANGELOG.md`**
Record the automated PR generation feature under `[v0.4.1]` / unreleased highlights.

- [ ] **Step 4: Update `docs/BACKLOG.md` & `docs/INTEGRATIONS.md`**
Add Phase 24 / PR generator milestone and GitHub workflow examples.

- [ ] **Step 5: Run verification suite**
Run:
`cargo clippy --all-targets -- -D warnings`  
`cargo test`  
Expected: 0 warnings, 100% tests passing.

- [ ] **Step 6: Commit documentation updates**

```bash
git add README.md docs/
git commit -m "docs: document flowscope pr automated GitHub PR security generator"
```

# Data Model: Developer Tooling & Git Integration (Phase 9)

## 1. Project Configuration Schema (`.flowscope/config.yaml`)

```yaml
version: "1.0"
scan:
  format: "sarif"
  fail_on_findings: false
  models_dirs:
    - ".flowscope/models"
  excludes:
    - "tests/"
    - "venv/"
```

## 2. Pre-Commit Hook Schema (`.pre-commit-hooks.yaml`)

```yaml
- id: flowscope
  name: Flowscope Security Scanner
  description: Fast, deterministic interprocedural taint and security invariant analysis
  entry: flowscope scan --fail-on-findings
  language: rust
  files: \.py$
  pass_filenames: true
```

## 3. GitHub Action Schema (`action.yml`)

```yaml
name: "Flowscope Security Scan"
description: "Run Flowscope interprocedural taint analysis and generate SARIF v2.1.0"
inputs:
  paths:
    description: "Paths or directories to scan"
    required: false
    default: "."
  output:
    description: "SARIF output file path"
    required: false
    default: "flowscope-results.sarif"
  fail_on_findings:
    description: "Fail the workflow if vulnerabilities are detected"
    required: false
    default: "false"
runs:
  using: "composite"
  steps:
    - name: Run Flowscope Scan
      shell: bash
      run: ...
```

## 4. Fix Remediation Suggestion Model

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationPatch {
    pub file: PathBuf,
    pub line: usize,
    pub cwe_id: String,
    pub original_line: String,
    pub patched_line: String,
    pub required_import: Option<String>,
    pub explanation: String,
}
```

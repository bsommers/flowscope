# Flowscope CI/CD, Git & Developer Integrations

Guide for integrating **Flowscope** into developer environments, pre-commit workflows, and CI/CD pipelines.

---

## 1. Pre-Commit Hook Integration

Add Flowscope to your `.pre-commit-config.yaml` for instant, sub-second pre-commit feedback on staged files:

```yaml
repos:
  - repo: https://github.com/bsommers/flowscope
    rev: v0.4.0
    hooks:
      - id: flowscope
```

---

## 2. GitHub Actions CI Workflow

Add automated scanning and SARIF upload to GitHub Code Scanning Alerts:

```yaml
name: "Flowscope Security Scan"

on:
  push:
    branches: [ "main", "master" ]
  pull_request:
    branches: [ "main", "master" ]

jobs:
  flowscope:
    name: "Flowscope Taint Analysis"
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: bsommers/flowscope@v0.4.0
        with:
          paths: "."
          fail-on-findings: "true"
          sarif-file: "flowscope-results.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "flowscope-results.sarif"
```

---

## 3. Baseline CI Gating

When onboarding Flowscope to legacy codebases, use **Baseline Mode** to suppress existing findings and only block PRs or builds when new vulnerabilities are introduced:

```bash
# 1. Generate initial baseline SARIF file from master branch
flowscope scan src/ --output .flowscope/baseline.sarif

# 2. In CI on PR branches, compare against baseline
flowscope scan src/ --baseline .flowscope/baseline.sarif --fail-on-findings

# A library with no framework entrypoints uses the same flag on both commands:
# flowscope scan src/ --source-mode all-params --output .flowscope/baseline.sarif
```

---

## 4. Inline Comment Suppressions

Flowscope supports flexible developer inline comment annotations:

```python
# Specific CWE suppression:
user_input = request.args.get("path")
os.system(user_input)  # flowscope: ignore[CWE-078]

# Standard linter compatibility:
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # noqa: CWE-089
open(file_path, "r")  # nosec
```

---

## 5. Automated Remediation & Auto-Patching

Flowscope can suggest and apply automated patches for detected vulnerabilities:

```bash
# Preview proposed fixes (dry-run)
flowscope fix --sarif findings.sarif

# Interactively apply patches to codebase
flowscope fix src/ --sarif findings.sarif --apply
```

---

## 6. IDE & Editor Integration (Language Server Protocol)

Flowscope includes a high-performance Language Server Protocol (LSP 3.17) daemon providing real-time in-editor security diagnostics (< 15ms latency) and one-click quickfixes.

```bash
# Start background daemon manually over stdio
flowscope lsp
```

- **Cursor & VS Code**: Install the extension in [`editors/cursor-vscode`](../editors/cursor-vscode).
- **Neovim, Zed, Helix, Emacs**: See complete configuration examples in the **[LSP How-To Guide](LSP_HOWTO.md)**.

---

## 7. Automated Remediation Pull Request Generation (GitHub Actions)

Flowscope can automatically create ready-to-merge Pull Requests containing verified security patches, taint provenance traces, taxonomy citations, and unit test guides.

### Headless CI Recipe with `flowscope pr --create-pr`

```yaml
name: "Flowscope Automated Remediation PRs"

on:
  schedule:
    - cron: "0 2 * * 1" # Run weekly security audit
  workflow_dispatch:

jobs:
  auto-remediate:
    name: "Generate Security PRs"
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Install Flowscope
        run: |
          curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash

      - name: Run Flowscope PR Generator
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          flowscope pr . \
            --output-dir .flowscope/remediations/ \
            --create-pr \
            --branch-prefix "flowscope/security-fix-"
```

### Portable Shell Script Recipe with `flowscope pr --script`

```yaml
      - name: Emit Remediation Script & Artifacts
        run: |
          flowscope pr . \
            --output-dir .flowscope/remediations/ \
            --script .flowscope/remediations/gh_pr.sh

      - name: Execute PR Script
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          if [ -f .flowscope/remediations/gh_pr.sh ]; then
            bash .flowscope/remediations/gh_pr.sh
          fi
```

---

## 8. Opt-in LLM commands are not part of CI

`flowscope scan` in the workflows above does not call a model and does not need an API key. `flowscope llm` subcommands (`verdict`, `mine`, `detect`, `triage`) run only when you invoke them. Leave them out of pre-commit and GitHub Actions unless you have decided to run Ollama or a hosted provider on that runner. A hosted provider sends the finding and the code context off the machine. See [`LLM.md`](LLM.md).


# Design Specification: Automated GitHub PR Security Remediation Generator

**Feature**: Automated GitHub PR Security Remediation Generator (`flowscope pr`)  
**Date**: 2026-09-13  
**Status**: Approved Architectural Specification  
**Document**: `docs/superpowers/specs/2026-09-13-github-pr-remediation-generator-design.md`  

---

## 1. Executive Summary & Strategic Rationale

Flowscope delivers sub-second interprocedural static application security testing (SAST) with 100% SARIF `codeFlows` dataflow fidelity. While `flowscope scan` detects vulnerabilities and `flowscope fix` can apply local AST patches, security engineers and open-source maintainers require an automated pipeline to triage scanned repositories, package verified remediation patches, and publish comprehensive, ready-to-merge Pull Requests against GitHub repositories.

This specification defines the `flowscope pr` subcommand and its supporting subsystems:
1. **Target Ingestion**: Seamless handling of local Git repositories and remote Git URLs via ephemeral sandboxed cloning.
2. **Deterministic & AI Remediation**: Patch synthesis using built-in AST sanitizers or configurable AI providers, verified with in-memory zero-regression re-scans.
3. **Standards-Compliant PR Markdown Synthesis**: Rich PR bodies containing executive summaries, multi-step taint dataflow provenance tables, authoritative taxonomy citations (Flowscope repo, MITRE CWE, CAPEC, ATT&CK, ATLAS, OWASP), code diffs, unit test templates, and dynamic reproduction checks.
4. **Flexible Dispatch Modes**: Direct GitHub PR creation (`gh pr create` or GitHub REST API), portable shell script generation (`gh_pr.sh`), or dry-run file exports (`PULL_REQUEST.md`, `remediation.patch`).

---

## 2. Core Architectural Principles & Invariants

1. **Principle I: Air-Gapped Local First**: The generator produces complete, valid Markdown reports, unified patches, and portable scripts without requiring an active network connection or third-party cloud service.
2. **Principle II: Zero-Regression AST Verification**: Proposed code remediations must pass internal sandbox re-scanning before being included in a PR, ensuring the vulnerability is eliminated without introducing compilation or syntax errors.
3. **Principle III: GitHub Ecosystem Compliance**: All PR templates strictly conform to GitHub Flavored Markdown (GFM) and standard Git/GitHub PR length and format limits.
4. **Principle IV: Closed Taxonomy Mappings**: Every reported finding links deterministically to Flowscope's canonical taxonomy definitions across CWE, CAPEC, ATT&CK, and ATLAS.

---

## 3. CLI Subcommand Specification

```bash
flowscope pr [TARGET] [OPTIONS]
```

### Arguments & Flags
- `TARGET`: Target path or remote Git URL (e.g. `.` or `https://github.com/org/repo.git`). Default: `.`.
- `-o, --output-dir <DIR>`: Directory to write output files (`PULL_REQUEST.md`, `remediation.patch`, `gh_pr.sh`).
- `--script [PATH]`: Emit a standalone POSIX-compliant bash script (`gh_pr.sh` by default) containing all git checkout, commit, push, and `gh pr create` commands.
- `--create-pr`: Execute Git branching, commit, push, and create the Pull Request via GitHub CLI (`gh`) or GitHub REST API (`GH_TOKEN`).
- `--dry-run`: Perform scan and synthesis, emitting PR artifacts to stdout or output directory without altering Git state or making network requests (default when neither `--create-pr` nor `--script` is specified).
- `--per-finding`: Generate separate PRs/branches per vulnerability finding (default: consolidated single PR).
- `--cwe <CWE_ID>`: Filter findings to specific CWE classes (e.g. `CWE-089`, `CWE-079`).
- `--branch-prefix <PREFIX>`: Branch naming prefix (default: `flowscope/fix-`).
- `--base-branch <BRANCH>`: Base target branch on remote (default: auto-detected default branch).
- `--ai`: Enable AI-assisted contextual patch synthesis (default: false, uses deterministic AST sanitizers).
- `--provider <PROVIDER>`: AI provider for `--ai` (`mock`, `anthropic`, `openai`, `gemini`, `ollama`).
- `--model <MODEL>`: Model override for selected `--provider`.

---

## 4. End-to-End Architecture & Dataflow

```
                    FLOWSCOPE PR GENERATION PIPELINE

   ┌──────────────────────────────────────────────────────────────────┐
   │                    Target Ingestion Layer                        │
   │  - Local Git Repo (inspect branch, remotes, working tree)        │
   │  - Remote Git URL (ephemeral shallow clone in ClonedRepoSandbox) │
   └────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │                       Core Scan Engine                           │
   │  - Multi-language AST parser & taint propagation                 │
   │  - SARIF Result set with 100% codeFlows dataflow traces          │
   └────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │                  Remediation & Sandbox Verifier                  │
   │  - AST Fixer / Sanitizer injection (or AI Coordinator)           │
   │  - In-memory dry-run scan (asserts 0 remaining findings)         │
   │  - Unified diff (.patch) synthesis                               │
   └────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │              PR Markdown & Citation Synthesis Engine             │
   │  - MITRE CWE, CAPEC, ATT&CK, ATLAS taxonomy mapping              │
   │  - Source-to-sink dataflow markdown table                        │
   │  - Unit test generator & manual curl reproduction commands       │
   └────────────────────────────────┬─────────────────────────────────┘
                                    │
                                    ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │                   Output & Dispatch Coordinator                  │
   │  ├── Mode A: Batch Shell Script Generator (gh_pr.sh)             │
   │  ├── Mode B: Direct GitHub Dispatch (gh CLI / REST API)          │
   │  └── Mode C: Dry-Run / Local File Exporter (PULL_REQUEST.md)     │
   └──────────────────────────────────────────────────────────────────┘
```

---

## 5. PR Template & Citation Specification

### Standard Generated PR Body Layout

```markdown
# 🛡️ [Security Fix] Resolve {CWE_NAME} ({CWE_ID})

## 1. Executive Summary
- **Vulnerability**: {CWE_NAME} ({CWE_ID})
- **Severity**: `{SEVERITY}`
- **Scanner**: [Flowscope SAST v0.4.0](https://github.com/nonontic/flowscope)
- **Impacted File**: `{FILE_PATH}:{SINK_LINE}`
- **Remediation Status**: Verified automatically via zero-regression AST sandbox re-scan.

---

## 2. Vulnerability Dataflow Trace (`codeFlows`)
Tainted untrusted input reaches an unescaped execution sink through the following path:

| Step | Type | Location | Code Snippet |
|:---|:---|:---|:---|
| 1 | **SOURCE** | `{SOURCE_FILE}:{SOURCE_LINE}` | `{SOURCE_SNIPPET}` |
| 2 | **PROPAGATE** | `{PROP_FILE}:{PROP_LINE}` | `{PROP_SNIPPET}` |
| 3 | **SINK** | `{SINK_FILE}:{SINK_LINE}` | `{SINK_SNIPPET}` |

---

## 3. Authoritative Taxonomy & Advisory Citations
- **Engine Reference**: [Flowscope GitHub Repository](https://github.com/nonontic/flowscope)
- **MITRE CWE Definition**: [{CWE_ID}: {CWE_NAME}](https://cwe.mitre.org/data/definitions/{CWE_NUM}.html)
- **CAPEC Attack Pattern**: [{CAPEC_ID}: {CAPEC_NAME}](https://capec.mitre.org/data/definitions/{CAPEC_NUM}.html)
- **MITRE ATT&CK Matrix**: [{ATTACK_ID}: {ATTACK_NAME}](https://attack.mitre.org/techniques/{ATTACK_ID}/)
- **MITRE ATLAS Matrix**: [{ATLAS_ID}: {ATLAS_NAME}](https://atlas.mitre.org/techniques/{ATLAS_ID}/)
- **OWASP Top 10**: [{OWASP_CATEGORY}](https://owasp.org/Top10/)

---

## 4. Remediation Details
### Changes Applied:
`{EXPLANATION_OF_SANITIZER_OR_PARAMETRIZATION}`

```diff
{UNIFIED_DIFF_SNIPPET}
```

---

## 5. Verification & Testing Instructions

### A. Static SAST Verification (Flowscope)
Run Flowscope to confirm the vulnerability is completely eliminated with 0 findings:
```bash
flowscope scan {TARGET_FILE}
```

### B. Automated Unit Test Guide
Add this regression test to your test suite:
```{LANG}
{SYNTHESIZED_UNIT_TEST_CODE}
```

### C. Dynamic / Manual Reproduction Check
Verify that malicious payloads are safely rejected/escaped:
```bash
curl -X POST "http://localhost:8000/{ENDPOINT}" -d '{MALICIOUS_PAYLOAD}'
```

---

*Generated by [Flowscope SAST](https://github.com/nonontic/flowscope) — Zero-Build Sub-Second Security Analysis.*
```

---

## 6. Batch Script Generator (`gh_pr.sh`) Specification

When invoked with `--script [PATH]`, the generator creates an executable script:

```bash
#!/usr/bin/env bash
set -euo pipefail

# Flowscope Security Remediation PR Creator
# Target: {TARGET_NAME}
# Generated: {TIMESTAMP}

BRANCH="{BRANCH_NAME}"
BASE_BRANCH="{BASE_BRANCH}"
PR_TITLE="{PR_TITLE}"
BODY_FILE="$(mktemp /tmp/flowscope-pr-body.XXXXXX.md)"

cleanup() {
    rm -f "$BODY_FILE"
}
trap cleanup EXIT

cat << 'EOF' > "$BODY_FILE"
{PR_MARKDOWN_CONTENT}
EOF

echo "==> Creating branch '$BRANCH' from '$BASE_BRANCH'..."
git checkout -b "$BRANCH"

echo "==> Applying verified remediation patch..."
git apply << 'EOF'
{PATCH_CONTENT}
EOF

echo "==> Committing changes..."
git add -u
git commit -m "{COMMIT_MESSAGE}"

echo "==> Pushing branch to origin..."
git push -u origin "$BRANCH"

echo "==> Opening Pull Request via GitHub CLI..."
if command -v gh >/dev/null 2>&1; then
    gh pr create \
        --title "$PR_TITLE" \
        --body-file "$BODY_FILE" \
        --base "$BASE_BRANCH" \
        --head "$BRANCH"
else
    echo "Notice: 'gh' CLI not found. Branch pushed successfully. Open PR manually at GitHub."
fi
```

---

## 7. Implementation Components

1. **CLI Parsing**: [src/cli/args.rs](src/cli/args.rs) — Add `Command::Pr` and associated options.
2. **PR Coordinator & Template Engine**: [src/report/pr.rs](src/report/pr.rs) — Implements markdown builder, taxonomy lookup, and script generator.
3. **Test Case Synthesis**: [src/report/pr_tests.rs](src/report/pr_tests.rs) or module in `pr.rs` — Language-specific unit test generation (pytest for Python, jest for JS/TS, testing package for Go).
4. **CLI Handler**: [src/cli/mod.rs](src/cli/mod.rs) — Wire `handle_pr` executing scan, fix, verification, and dispatch.

---

## 8. Verification & Test Plan

1. **Unit Tests**:
   - `test_pr_markdown_formatting`: Asserts all sections (Executive Summary, Provenance, Citations, Diffs, Unit Tests) render correctly.
   - `test_taxonomy_citation_resolution`: Asserts CWE-089, CWE-078, CWE-079, CWE-022, CWE-502 resolve correct MITRE, CAPEC, ATT&CK, and ATLAS URLs.
   - `test_batch_script_generation`: Asserts `gh_pr.sh` contains valid POSIX bash commands and properly escaped heredocs.
2. **Integration Tests**:
   - `test_pr_dry_run_local_repo`: Runs `flowscope pr` on sample test fixtures in `--dry-run` mode and checks generated files.
   - `test_pr_script_emission`: Tests `--script` flag outputs runnable script file.
   - `test_pr_per_finding_mode`: Tests splitting multiple findings into independent PR bodies and scripts.
3. **Lint & Quality Gates**:
   - `cargo clippy --all-targets -- -D warnings` (0 warnings).
   - `cargo test` (100% passing).

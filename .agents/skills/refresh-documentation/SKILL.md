---
name: refresh-documentation
description: Multi-step procedure and verification checklist for refreshing project documentation, sitemaps, CLI references, release notes, and cross-references whenever a new feature is added or modified.
---

# Refresh Documentation Skill

Use this skill whenever completing a feature, bugfix, or development milestone to perform an end-to-end documentation audit and synchronization across the repository.

---

## When to Run

Run this workflow whenever:
1. A new CLI subcommand, flag, or option is added (`src/cli/args.rs`, `src/cli/mod.rs`).
2. A new language parser or framework model is introduced (`src/ir/`, `rules/`).
3. A reporting format or output renderer is added or modified (`src/report/`, `src/sarif/`).
4. An editor plugin, LSP feature, or CI integration is created or updated (`src/lsp/`, `editors/`, `.github/`).
5. A milestone or development phase is concluded.

---

## Step-by-Step Execution Checklist

### 1. Audit Recent Code & Feature Changes
Inspect `git diff` or recent commits to identify what user-facing capabilities changed:
```bash
git status
git diff --stat HEAD~1
```

### 2. Update Core Root Documentation
- [ ] **`README.md`**:
  - Update version badges (`vX.Y.Z`).
  - Add/update relevant commands in the Quickstart section.
  - Update bullet points in `Core Capabilities`.
  - Ensure the `Documentation & Sitemap` table includes all new or updated guides.

### 3. Update Detailed Technical References in `docs/`
- [ ] **`docs/CLI_REFERENCE.md`**:
  - Ensure the *Available Subcommands* table lists every subcommand.
  - Document all positional arguments, options, flags, and default values.
  - Provide copy-pasteable CLI example snippets.
- [ ] **`docs/RELEASE_NOTES.md`**:
  - Add a concise, structured section for the active release version summarizing key benefits, technical mechanics, and getting-started steps.
- [ ] **`docs/CHANGELOG.md`**:
  - Add structured bullet points under `Added`, `Changed`, `Fixed`, or `Deprecated`.
- [ ] **`docs/BACKLOG.md`**:
  - Mark completed phase tasks with `[x]`.
  - Update `Last Updated` date and `Current Release`.
- [ ] **`docs/INTEGRATIONS.md`**:
  - Update pre-commit hook versions, GitHub Action YAML examples, and editor integration snippets.
- [ ] **`docs/flowscope-one-pager.md`**:
  - Keep executive stats, covered CWE count, supported frameworks, and languages accurate.

### 4. Update Editor & Packaging Documentation
- [ ] **`editors/cursor-vscode/README.md`**:
  - Keep configuration settings and install commands up to date.
- [ ] **`editors/cursor-vscode/package.json`**:
  - Ensure `version`, command titles, and configuration schemas match CLI capabilities.

### 5. Path & Relative Link Hygiene Check
Ensure no absolute local file paths (`/home/...`) exist in markdown files:
```bash
# Check for any accidental hardcoded absolute paths:
git diff | grep -E "/home/|file:///"
```

### 6. Run Quality Verification & Dual-Remote Synchronization
```bash
# Verify code quality and 0 warnings:
cargo clippy --all-targets -- -D warnings

# Verify all tests pass:
cargo test

# Synchronize upstream and origin:
./scripts/sync_repo.sh && git push upstream master
```

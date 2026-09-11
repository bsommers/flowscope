---
name: refresh-documentation
description: Enforces continuous synchronization of project documentation whenever features, CLI commands, flags, language parsers, or engine capabilities are added or modified.
---

# Always Refresh Project Documentation on Feature Changes

## Context & Scope
Applies to all code changes that introduce, alter, or deprecate:
- CLI subcommands, arguments, or flags (`src/cli/`)
- IR parsers, language frontends, or framework synthesizers (`src/ir/`)
- Taint engine logic, sanitizers, or invariants (`src/engine/`, `rules/`)
- Report formats, diagrams, or export options (`src/report/`, `src/sarif/`)
- Editor integrations, LSP daemon protocol, or plugins (`src/lsp/`, `editors/`)
- Packaging, installation scripts, or CI workflows (`scripts/`, `.github/workflows/`)

---

## The Rule

```
NO FEATURE IMPLEMENTATION IS COMPLETE WITHOUT SYNCHRONIZED DOCUMENTATION
```

Before claiming completion, marking a milestone done, or creating a final commit:

### Step 1: Execute the Documentation Checklist
Review and update every applicable document:

| Document | Required Actions |
| :--- | :--- |
| **`README.md`** | Update version badges, Quickstart commands, Core Capabilities, and the Documentation Sitemap table. |
| **`docs/CLI_REFERENCE.md`** | Add new commands to the Available Subcommands Overview Table, document flags/defaults, and provide CLI invocation examples. |
| **`docs/RELEASE_NOTES.md`** | Provide a balanced, executive summary of the capability under the current version release notes. |
| **`docs/CHANGELOG.md`** | Add structured bullet points under `Added`, `Changed`, or `Fixed` following Semantic Versioning. |
| **`docs/BACKLOG.md`** | Mark milestone checkboxes `[x]`, update `Last Updated` date and `Current Release`. |
| **`docs/INTEGRATIONS.md`** | Update CI/CD workflow snippets, pre-commit config versions, and editor instructions. |
| **`docs/flowscope-one-pager.md`** | Synchronize high-level architecture stats, covered CWE count, supported frameworks, and languages. |
| **`editors/cursor-vscode/`** | If CLI flags or LSP commands change, update `package.json` contributes and `editors/cursor-vscode/README.md`. |

---

### Step 2: Strict Link & Path Hygiene
- **Zero Absolute Paths**: Never use `/home/bill/...` or machine-specific absolute URIs in docs or tests.
- **Valid Relative Links**: Ensure all cross-references resolve properly (e.g. `docs/LSP_HOWTO.md`, `../docs/CLI_REFERENCE.md`).

---

### Step 3: Dual-Remote Synchronization
Always verify code quality and sync both remotes:
```bash
cargo clippy --all-targets -- -D warnings
cargo test
./scripts/sync_repo.sh && git push upstream master
```

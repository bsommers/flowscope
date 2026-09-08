# Flowscope Future Backlog & Feature Pipeline

**Created**: 2026-09-08  
**Status**: Active Backlog  

---

## 1. Developer Tooling & Git Integration (Option 3)
*Target: Post-Phase 8*

### Items:
- [ ] **Native Pre-Commit Hook**: Create `.pre-commit-hooks.yaml` in repo root to enable one-line integration in developer repositories:
  ```yaml
  - repo: https://github.com/bsommers/flowscope
    rev: v0.2.0
    hooks:
      - id: flowscope
  ```
- [ ] **CLI Scaffolding Command (`flowscope init`)**: Scaffold `.flowscope/` directory, default configuration `.flowscope.yaml`, and custom model packs `.flowscope/models/`.
- [ ] **GitHub Action Workflow**: Official GitHub Action (`flowscope/action@v1`) that scans PR diffs, uploads SARIF directly to GitHub Code Scanning Alerts tab, and blocks merges on high-severity findings.
- [ ] **Interactive Remediation CLI (`flowscope fix`)**: Interactively suggest and apply sanitization/guard patches based on SARIF finding code flows.

---

## 2. Additional Language Frontends
- [ ] JavaScript / TypeScript frontend via `tree-sitter-typescript` (Express, Next.js, Fastify).
- [ ] Go frontend via `tree-sitter-go` (net/http, Gin, Fiber).

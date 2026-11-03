# GitHub Repository Settings & "About" Section Reference

This document records the authoritative GitHub metadata configuration for `flowscope` across both the authoritative upstream repository (`bsommers/flowscope`) and the organizational repository (`nonontic/flowscope`).

---

## 1. Repository "About" Settings

| Field | Configuration Value |
| :--- | :--- |
| **Description** | `⚡ Sub-second interprocedural SAST engine in pure Rust. CodeQL-grade taint analysis at linter speed (~21ms) with zero build steps and 100% SARIF flow fidelity.` |
| **Website / Homepage** | `https://github.com/nonontic/flowscope` |
| **Repository Topics** | `sast`, `security`, `rust`, `taint-analysis`, `vulnerability-scanner`, `codeql`, `tree-sitter`, `sarif`, `static-analysis`, `appsec`, `polyglot`, `interprocedural` |
| **Include in home page** | Releases, Packages, Environments |

---

## 2. Branding Assets & Dimensions

Official vector branding assets live under [`assets/`](../assets/):

| Asset Path | Format / Size | Description / Target Use |
| :--- | :--- | :--- |
| `assets/flowscope-logo.svg` | SVG (960×260) | Horizontal high-tech vector logotype for README headers & docs |
| `assets/flowscope-logo.png` | PNG (960×260) | Raster high-res logotype |
| `assets/flowscope-banner.svg` | SVG (1280×640) | 2:1 Hero banner for GitHub Social Preview card & announcements |
| `assets/flowscope-banner.png` | PNG (1280×640) | Raster 2:1 GitHub Open Graph social preview |
| `assets/flowscope-icon.svg` | SVG (512×512) | Vector square app icon with cybernetic scope & taint vector |
| `assets/flowscope-icon.png` | PNG (512×512) | Raster app icon / avatar / profile icon |
| `assets/flowscope-icon-256.png` | PNG (256×256) | High-DPI icon asset |
| `assets/flowscope-icon-128.png` | PNG (128×128) | Medium-DPI icon asset |
| `assets/flowscope-icon-64.png` | PNG (64×64) | Standard icon asset |
| `assets/flowscope-icon-32.png` | PNG (32×32) | Desktop / taskbar icon asset |
| `assets/flowscope-icon-16.png` | PNG (16×16) | Tiny UI icon asset |
| `assets/favicon.ico` | ICO (Multi-res) | Browser favicon for HTML dashboard and documentation sites |

---

## 3. Synchronizing Settings via GitHub CLI

To re-apply or synchronize repository settings across remotes:

```bash
# Upstream (bsommers/flowscope)
gh repo edit bsommers/flowscope \
  -d "⚡ Sub-second interprocedural SAST engine in pure Rust. CodeQL-grade taint analysis at linter speed (~21ms) with zero build steps and 100% SARIF flow fidelity." \
  -h "https://github.com/nonontic/flowscope" \
  --add-topic sast,security,rust,taint-analysis,vulnerability-scanner,codeql,tree-sitter,sarif,static-analysis,appsec,polyglot,interprocedural

# Organization (nonontic/flowscope)
gh repo edit nonontic/flowscope \
  -d "⚡ Sub-second interprocedural SAST engine in pure Rust. CodeQL-grade taint analysis at linter speed (~21ms) with zero build steps and 100% SARIF flow fidelity." \
  -h "https://github.com/nonontic/flowscope" \
  --add-topic sast,security,rust,taint-analysis,vulnerability-scanner,codeql,tree-sitter,sarif,static-analysis,appsec,polyglot,interprocedural
```

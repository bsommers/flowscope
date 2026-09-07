# Contract: Markdown Report Shape

The exact, testable structure `--format markdown` produces (FR-001-FR-004, FR-008, FR-011-FR-013).

## Top-level structure

```markdown
# flowscope Scan Report

<one paragraph: tool version, and either "N findings" or "No findings were reported.">

## Findings

### CWE-078: OS Command Injection — `entry` (entry.py:5)

<finding's own message/description, Markdown-escaped (research.md #8)>

**Path:**

```text
<ASCII diagram — research.md #4>
```

```mermaid
<Mermaid diagram — research.md #5>
```

<repeated per finding, in the same order `ScanRun.findings` already provides>

## Coverage Gaps

<one entry per `CoverageGapFinding`, distinctly headed from a Findings entry — FR-003>

## Errors

<one entry per `ScanError` — a file that could not be parsed/read>
```

- The `## Findings` section is always present, even with zero findings (FR-004) — in that case its
  body is the explicit "No findings were reported." sentence, no empty heading with nothing under
  it.
- `## Coverage Gaps` and `## Errors` sections are omitted entirely when their respective list is
  empty — never rendered as an empty heading (keeps a clean report the common case: no gaps, no
  errors).
- Every heading/body text interpolating a finding's own free-text message uses
  `escape_markdown` (research.md #8) — never raw interpolation.

## `--output` behavior (FR-011)

Identical to `--format sarif`'s existing behavior: `--output <path>` writes the Markdown document
to `<path>`; its absence writes to stdout. No new flag semantics.

## Determinism

Given the same `ScanRun` (i.e., the same scan inputs, unchanged from Phase 1-5's existing
determinism guarantee, constitution Principle III), the Markdown report — including both diagram
forms — MUST be byte-for-byte identical across repeated runs. Nothing in this feature introduces
any new non-determinism (no wall-clock/random data in the rendered output).

# Quickstart: Human-Readable Report Rendering

**Feature**: `specs/010-report-rendering/spec.md`

A validation guide, not an implementation guide. See `contracts/` for exact rendering rules and
`data-model.md` for entity shapes.

## Prerequisites

A Rust stable toolchain (ADR 0002). No new runtime prerequisite — this feature adds no new
dependency beyond what's already present (research.md #9; Mermaid rendering happens in the
*viewer*, never inside flowscope itself).

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — a Markdown report instead of raw SARIF (P1)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ --format markdown
```

**Expected outcome**: a Markdown document (not JSON) — a `## Findings` section containing at least
one entry with a `CWE-078` heading, the affected file/function, and its path
(`contracts/markdown-report-shape.md`).

## Validate: User Story 1 — zero findings still produces a valid report (Acceptance Scenario 2)

```bash
mkdir -p /tmp/flowscope-empty-quickstart && echo "x = 1" > /tmp/flowscope-empty-quickstart/clean.py
./target/release/flowscope scan /tmp/flowscope-empty-quickstart --format markdown
```

**Expected outcome**: a valid Markdown document whose `## Findings` section explicitly states no
findings were reported — never an empty file.

## Validate: User Story 1 — `--output` writes to a file (Acceptance Scenario 4)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ \
  --format markdown --output /tmp/report.md
cat /tmp/report.md | head -5
```

**Expected outcome**: the report is written to `/tmp/report.md`, nothing printed to stdout —
identical `--output` behavior to `--format sarif`.

## Validate: User Story 2 — ASCII and Mermaid diagrams agree with the finding's own path (P2)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ --format markdown \
  | grep -A 20 '```mermaid'
```

**Expected outcome**: a `flowchart TD` block with one node per path step (source, any
propagators, sink), `-->` edges connecting them in order — the same steps and order the plain
ASCII box diagram immediately above it in the report also shows (`contracts/diagram-format.md`;
SC-002).

## Validate: User Story 2 — cross-boundary findings show their package/service label (Acceptance Scenario 3)

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/chain/packages/app/src \
  tests/fixtures/crossmodule/chain/packages/forward/src \
  tests/fixtures/crossmodule/chain/packages/sink/src \
  --format markdown | grep -A 2 "package '"
```

**Expected outcome**: each diagram node/box for this Phase 4 multi-package finding shows its own
package label, mirroring the same `roots.len() > 1`-gated label Phase 4's SARIF output already
carries.

## Validate: User Story 3 — a single finding's diagram, standalone

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ \
  --format sarif --output /tmp/report.sarif.json
./target/release/flowscope diagram --input /tmp/report.sarif.json --finding 0 --format mermaid
```

**Expected outcome**: exactly one Mermaid diagram, matching byte-for-byte the diagram the same
finding would get embedded as within the full Markdown report (SC-005).

## Validate: an unknown finding selector is a clear error (Acceptance Scenario 2, FR-010)

```bash
./target/release/flowscope diagram --input /tmp/report.sarif.json --finding 999 --format ascii; echo "exit: $?"
```

**Expected outcome**: a clear error message, non-zero exit code — never a fabricated or empty
diagram.

## Validate: SARIF output is completely unaffected (FR-013)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ --format sarif > /tmp/a.json
./target/release/flowscope scan tests/fixtures/crossfile/from_import/ > /tmp/b.json  # default
diff /tmp/a.json /tmp/b.json && echo "identical: default format is still sarif, unaffected"
```

**Expected outcome**: `--format sarif` and the default (no `--format` given) remain byte-identical
to every prior phase's own output — this feature changes nothing about SARIF.

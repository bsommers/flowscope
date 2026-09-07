# Phase 0 Research: Human-Readable Report Rendering — Flow Diagrams and Markdown Reports

Resolves every open technical question implied by `spec.md` and its Technical Context before
Phase 1 design. Each item: Decision, Rationale, Alternatives considered.

## 1. Correction found during planning: no finding has fewer than two path steps

**Decision**: `spec.md`'s Acceptance Scenario 4 (User Story 2) and FR-008 originally described a
"single-step" finding. Verified directly against `src/engine/model.rs`: `Finding.code_flow`'s own
doc comment states it "Always has at least two entries — enforced by construction... not checked
after the fact" (a source step and a sink step, at minimum). The spec was corrected before
planning continued: the simplest real case is a two-node diagram, not a one-node one.

**Rationale**: this project's own established discipline — verify an assumption against the real
model before building on it, the same check applied throughout Phase 3-5's own planning (e.g.
Phase 4's `src/ir/mod.rs` class/decorator gap, Phase 5's `Expr::Literal` text gap).

## 2. Rendering architecture — a sibling renderer, not a SARIF-to-Markdown converter

**Decision**: a new `src/report/` module, structured as a sibling to `src/sarif/` — `render_markdown(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String`, taking the exact
same inputs `sarif::to_sarif` already takes. The primary `--format markdown` path never
round-trips through SARIF JSON at all; it reads the same `ScanRun`/`Finding`/`CodeFlowStep` model
SARIF serialization already reads.

**Rationale**: SC-002 requires the ASCII diagram, the Mermaid diagram, and the finding's own path
to always agree — trivially guaranteed by construction when both the Markdown report and the
diagrams are derived from the exact same in-memory `Finding.code_flow`, in the same process, never
by independently re-deriving anything from a serialized intermediate. Avoiding a SARIF round-trip
for the primary path also avoids a whole class of lossy-conversion bugs (a JSON schema detail
silently dropped, then misread back).

**Alternatives considered**: implementing `--format markdown` by first calling `sarif::to_sarif`
and then transforming the resulting `SarifDocument` — rejected: this would make the Markdown
renderer depend on SARIF's own schema shape rather than the richer internal model, and would
reintroduce exactly the round-trip risk item 2's rationale rejects. (User Story 3's standalone
diagram capability is the deliberate, narrow exception — see item 6.)

## 3. Diagram data source — the same `Vec<CodeFlowStep>` for both formats

**Decision**: one shared function, `diagram::steps_from(finding: &Finding) -> &[CodeFlowStep]`
(effectively just `&finding.code_flow`, but named for clarity at call sites), feeds both
`diagram::render_ascii(steps) -> String` and `diagram::render_mermaid(steps) -> String`. Neither
renderer computes or infers any step of its own — both are pure formatting functions over data
that already exists.

**Rationale**: the single-source-of-truth design item 2 established, restated at the diagram
level specifically since FR-006's own wording is explicit about ASCII/Mermaid/underlying-path
agreement.

## 4. ASCII diagram format — a vertical box-and-arrow chain

**Decision**: each step renders as a bordered text box containing its message and its
file:line (function) — and package/service label when present (Phase 3/4/5's own extensions,
`CodeFlowStep`) — with a `|` / `v` connector between consecutive boxes. Example (a two-file Phase
3 finding):

```text
+----------------------------------------------+
| source: parameter 'host'                      |
| entry.py:5 (function 'entry')                 |
+----------------------------------------------+
                     |
                     v
+----------------------------------------------+
| sink: os.system(...) executes a shell command |
| utils.py:5 (function 'run_ping')              |
+----------------------------------------------+
```

**Rationale**: readable in a plain terminal or a pager with zero rendering support — the explicit
requirement behind FR-005 ("no Markdown or Mermaid rendering required"). A vertical layout avoids
line-wrapping problems a horizontal one would hit for a long path or long step messages, at the
cost of vertical space, which is cheap in every context this format targets (terminal scrollback,
a plain-text file).

**Alternatives considered**: a horizontal `A -> B -> C` one-liner — rejected for anything but the
shortest paths, since step messages (a sink's own rule description) can be long, and a wrapped
horizontal arrow chain is harder to read than a vertical one.

## 5. Mermaid diagram format — a `flowchart TD` block

**Decision**: each step becomes one Mermaid node (`n0`, `n1`, ... — positional IDs, not derived
from message content, since a message may contain characters Mermaid's own ID syntax forbids),
labeled with the same content as the ASCII box (message, file:line, function, package/service
when present), joined by `-->` edges in path order:

````markdown
```mermaid
flowchart TD
    n0["source: parameter 'host'<br/>entry.py:5 (entry)"]
    n1["sink: os.system(...)<br/>utils.py:5 (run_ping)"]
    n0 --> n1
```
````

**Rationale**: `flowchart TD` (top-down) reads in the same natural top-to-bottom order as the
ASCII rendering and as the underlying path itself — consistent visual direction across both
formats. Positional node IDs sidestep needing to sanitize arbitrary message text into a valid
Mermaid identifier; only the node *label* (inside `[...]`) needs escaping (item 8), not the ID
itself.

**Alternatives considered**: a `sequenceDiagram` (participants = files/functions, messages = taint
steps) — rejected: sequence diagrams model *interaction between actors over time*, but a taint
path's real structure is closer to "one continuous line the whole way," better served by a
flowchart. Left-right (`flowchart LR`) — rejected in favor of top-down, matching the ASCII
rendering's own vertical orientation for direct visual consistency between the two formats.

## 6. Standalone diagram generation (User Story 3) — the one place this feature reads SARIF back in

**Decision**: a new, narrow CLI entry point (exact shape — a subcommand vs. a `scan` flag — left
to task-level design, per spec.md's own Assumptions) accepts a path to a previously-produced SARIF
file and an identifier for one specific result within it (its index, or another stable
identifier), parses just that one result's `codeFlows` (via `serde_json`, already a dependency —
no new parsing capability), reconstructs the same minimal step data
`diagram::render_ascii`/`render_mermaid` need, and renders exactly one diagram in exactly one
requested format.

**Rationale**: this is a genuinely different entry point than the primary Markdown-report path
(item 2) — its whole purpose (per User Story 3) is embedding one finding's diagram into another
tool or document *after* a scan already ran and produced SARIF, so consuming that SARIF file is
the correct, natural interchange boundary here, not a violation of item 2's "avoid round-tripping"
principle (which is specifically about the *primary* report-generation path having no reason to
serialize-then-reparse its own in-process data).

**Alternatives considered**: requiring the *original* scanned source files to still be present and
re-running enough of the scan to regenerate the specific finding — rejected as needlessly
expensive and fragile (the source may have changed since the scan ran); the already-produced SARIF
file already contains everything a diagram needs (the ordered `codeFlows` steps), so re-scanning
would add cost and a new failure mode for no benefit.

## 7. `--format markdown` wiring — extends the existing, already-anticipated flag

**Decision**: `src/cli/args.rs`'s existing `format: String` field (currently accepting only
`"sarif"`, with a doc comment already calling it "reserved for forward compatibility") gains a
second recognized value, `"markdown"`. `src/cli/mod.rs`'s `run()` branches on it after the same
scan pipeline (parsing, summary computation, finding composition) completes — the *only* thing
that changes between the two formats is which renderer converts the already-fully-computed
`ScanRun` into an output string.

**Rationale**: uses the extension point this project already, explicitly designed for, rather
than adding a parallel flag or a new subcommand for what both existing precedent and the flag's
own doc comment already anticipated as its purpose.

**Alternatives considered**: a separate `flowscope report` subcommand duplicating `scan`'s own
argument set (paths, rules, etc.) — rejected as needless duplication when `--format` already
exists specifically to select an output representation of the same scan.

## 8. Escaping — one small, shared utility, not per-renderer ad hoc handling

**Decision**: one function, `escape_markdown(s: &str) -> String` (backtick, pipe, angle-bracket
escaping) and one, `escape_mermaid_label(s: &str) -> String` (quote escaping, since Mermaid node
labels are double-quoted strings), each used everywhere a finding's own free-text message is
interpolated into the Markdown report or a Mermaid node label respectively.

**Rationale**: a finding's message text originates from a detection rule's own `description`
field (`rules/python/*.yaml`, free text a rule author writes) — it must never be assumed safe to
interpolate directly into either output format's own syntax (FR-012). Centralizing this in two
named functions (rather than escaping inline at each interpolation site) makes it auditable that
every interpolation site actually uses one, the same discipline this project already applies
elsewhere (e.g. `sarif::serialize`'s single `package_label` helper rather than inlining the same
logic at each call site).

## 9. No new ADR (constitution Principle II)

**Decision**: no new implementation language or component-in-Principle-II's-sense — `src/report/`
is pure Rust string-building logic within the already-decided engine (ADR 0002), consuming
existing `serde_json` (only for User Story 3's SARIF-parsing entry point, item 6) and no other new
dependency.

**Rationale**: mirrors every prior phase's identical conclusion for a pure extension of the
already-decided architecture.

## 10. No detection-logic or SARIF-output change (constitution Principle VI)

**Decision**: this feature reads `ScanRun`/`Finding`/`CodeFlowStep` — it never mutates them, adds
no new field to them, and `sarif::to_sarif`'s own output is byte-for-byte unaffected by this
feature's existence (FR-013). Principle VI's "output MUST be native SARIF v2.1.0" mandate continues
to describe `--format sarif` (the unchanged default) exactly as before.

**Rationale**: keeps this feature strictly additive, consistent with its own settled scope
decision (spec.md's Input section) and every prior phase's own "must not regress existing output"
discipline (Phase 3/4/5's own FR-009/FR-008-shaped regression requirements, applied here to a
different kind of output rather than a different kind of finding).

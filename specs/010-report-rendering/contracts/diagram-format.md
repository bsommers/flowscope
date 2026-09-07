# Contract: Flow Diagram Formats

The exact, testable rendering rules FR-005-FR-007, FR-009-FR-010, SC-002-SC-003 are checked
against. Both forms below are produced from the identical `Vec<CodeFlowStep>` (research.md #3) —
this contract exists to keep them in lockstep, not to allow them to diverge in shape independently.

## Shared node content (both formats)

For step `i` in a finding's `code_flow`, the rendered content is exactly:

```text
<step.message>
<step.file>:<step.line> (<step.function>)[, package '<package label>']
```

- The package/service clause is present only when the scan spanned more than one Package Root
  (Phase 4/5's existing `roots.len() > 1` gate, `sarif::serialize`'s own `package_label` — reused
  verbatim, not reimplemented, research.md #3).
- `step.message` is Markdown-escaped for the ASCII form (embedded in a fenced code block, so no
  escaping is actually needed there — code blocks are literal) and Mermaid-label-escaped for the
  Mermaid form (research.md #8).

## ASCII form (`diagram::render_ascii`)

- One bordered box per step (research.md #4's exact layout), in `code_flow` order, top to bottom.
- Consecutive boxes connected by a centered `|` line then a `v` line — never omitted, even between
  the minimum two-step case (research.md #1).
- Box width is sized to its own longest content line — no fixed/truncated width, so no content is
  ever cut off (a long message wraps the box wider, not the text shorter).

## Mermaid form (`diagram::render_mermaid`)

- A ` ```mermaid ` fenced block containing a `flowchart TD` diagram.
- One node per step, ID `n<i>` (positional, zero-based — never derived from message content,
  research.md #5), label the shared content above (with `<br/>` separating the message line from
  the file/function/package line), wrapped in `"..."` (a quoted Mermaid string, required once the
  label can contain arbitrary escaped text).
- Edges: `n0 --> n1 --> n2 ...` in `code_flow` order — a single, unbranching chain (a finding's
  path is always one linear sequence, never a real branch, so no diagram layout logic needs to
  handle graph branching).
- Must be valid Mermaid syntax parseable by a standard Mermaid renderer for every step count from
  the minimum (2) up through the deepest chain any shipped phase can produce (SC-003) — verified
  by a contract test asserting the exact expected text for a known multi-step fixture, not merely
  "no panic."

## Standalone diagram entry point (User Story 3)

Given a SARIF file and a result selector, the diagram produced MUST be byte-for-byte identical to
what the full Markdown report would have embedded for that same finding (SC-005) — since both
consume the same shared node-content rule above, just fed from parsed SARIF `codeFlows` locations
instead of a live `CodeFlowStep` (research.md #6, `data-model.md`'s `Standalone Diagram Request`).
A selector matching no result in the given file produces a clear error (FR-010), never an empty or
fabricated diagram.

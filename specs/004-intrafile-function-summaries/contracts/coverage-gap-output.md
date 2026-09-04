# Contract: Coverage-Gap Output

**Feature**: `specs/004-intrafile-function-summaries/spec.md`

This extends Phase 1's output contract
(`specs/001-single-function-taint/contracts/cli-interface.md`) with the one new SARIF shape this
feature introduces: a distinct, explicit signal when a function's cross-function summary
computation could not complete within the scanner's complexity bounds (FR-006), so it is never
indistinguishable from a clean scan (SC-005). Everything in Phase 1's contract not mentioned here
is unchanged.

## Where it appears

A coverage gap is a `toolExecutionNotification`, the same channel Phase 1 already uses for
per-file parse failures — never a `result` (a coverage gap is not a vulnerability finding; see
`research.md` #7 for why overloading `results` would corrupt precision/recall scoring against
`bsommers/synth`'s gold file).

```json
{
  "runs": [
    {
      "invocations": [
        {
          "toolExecutionNotifications": [
            {
              "descriptor": { "id": "flowscope/coverage-gap" },
              "level": "warning",
              "message": { "text": "Same-file summary computation for 'process_upload' did not complete within its work budget; cross-function findings involving this function may be incomplete." },
              "locations": [
                { "physicalLocation": { "artifactLocation": { "uri": "example.py" }, "region": { "startLine": 40 } } }
              ]
            }
          ]
        }
      ]
    }
  ]
}
```

- `descriptor.id` is always exactly `"flowscope/coverage-gap"` — a fixed, documented identifier so
  tooling can distinguish this from Phase 1's existing parse-failure notification (which uses a
  different descriptor id) without string-matching the human-readable message.
- `locations[0]` points at the affected function's definition line.
- `level` is `"warning"`, matching Phase 1's parse-failure notifications — a coverage gap doesn't
  fail the scan (exit code is unaffected by its presence alone; see Phase 1's exit-code contract).

## What it does NOT affect

- The affected function's own already-complete, single-function findings (Phase 1 behavior,
  FR-008) are still reported normally as `results` — a coverage gap only means *cross-function*
  composition into or through that function is incomplete, not that the function goes unanalyzed
  entirely.
- Every other function in the file, including ones that call the gapped function, are analyzed
  normally except for the specific composed facts that depended on the gapped function's summary
  (research.md #3; `data-model.md`'s Coverage-Gap Finding validation rule).

## Determinism

Given byte-identical input and the same flowscope version, whether a coverage gap fires (and for
which function) MUST be identical across runs — the work-budget bound is a fixed, deterministic
function of the same-file call graph's shape, not of wall-clock time or iteration ordering
(constitution Principle III).

# Contract: Sample Outcome Classification

The exact rule the harness applies to classify one Extracted Sample's Sample Outcome
(`data-model.md`), given flowscope's findings output for that sample's scan directory.

## Precondition: coverage check (FR-009, research.md #6)

Before matching, check whether the sample's labeled CWE (vulnerable samples only) has a
corresponding flowscope rule file (`rules/python/cwe-*.yaml` in the flowscope checkout being
evaluated):

- No corresponding rule file → outcome is **`cwe_not_covered`**. No further matching is performed.

## Precondition: parse/coverage-gap check

If flowscope's run against the sample's scan directory reports a read/parse error for any of the
sample's `files` (`ScanRun.errors`, mirrored in the report's warnings), or reports a coverage-gap
finding whose function is defined in any of the sample's `files`:

- Outcome is **`parse_coverage_gap`**. No further matching is performed, and this sample
  contributes to neither the accuracy nor the false-positive-rate denominators (`data-model.md`'s
  Evaluation Metrics).

## Vulnerable sample matching (true_positive / false_negative)

A vulnerable sample's finding search scans every result in flowscope's findings output for the
sample's scan directory where:

1. `ruleId` equals the sample's labeled CWE, **and**
2. the finding's code flow contains a step whose message text begins with `sink:` (the existing,
   stable convention every current rule's output already uses — verified directly against the
   `os.system`/CWE-078 example in `src/cli/mod.rs`'s own scan output shape) whose
   `physicalLocation.artifactLocation.uri` matches the label's `file`, **and**
3. that same step's `region.startLine` falls within `[label.start_line - 3, label.end_line + 3]`
   (research.md #5's fixed tolerance).

- At least one matching finding → **`true_positive`**.
- No matching finding → **`false_negative`**.

## Safe sample matching (true_negative / false_positive)

A safe sample's finding search scans every result in flowscope's findings output for the sample's
scan directory where `ruleId` equals the CWE being evaluated for this safe sample (the CWE of its
paired vulnerable sample, when `pair_id` is present; for an unpaired DiverseVul/PrimeVul safe
sample, every CWE class flowscope covers is checked in turn, each contributing independently to
that CWE's own safe-code false-positive rate) and `physicalLocation.artifactLocation.uri` matches
any of the sample's `files` — **no line-range restriction** (research.md #5: a fix's whole point
is that the vulnerable construct is gone from the file entirely, so any same-CWE finding anywhere
in it is a genuine false alarm).

- Any matching finding → **`false_positive`**.
- No matching finding → **`true_negative`**.

## Worked example

Given the vulnerable sample `{cwe: "CWE-078", file: "utils.py", start_line: 5, end_line: 5}` and
flowscope's own documented output shape (`src/cli/mod.rs` scan of
`tests/fixtures/crossfile/from_import/`, reproduced in `quickstart.md`'s Prerequisites section):
a result with `ruleId: "CWE-078"` whose code flow's final step's message begins
`"sink: os.system executes..."`, location `utils.py` line 5 — line 5 is within `[2, 8]`
(`5 - 3` to `5 + 3`) — matches. That sample is a `true_positive`.

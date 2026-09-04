# Contract: Detection Rule Authoring Format

**Feature**: `specs/001-single-function-taint/spec.md`

This is the contract a rule author (human, or an LLM operating in the bounded, human-reviewed
suggestion role constitution Principle III permits) writes against when adding or changing a
`DetectionRule` (`data-model.md`). It is a content format, not a code interface — rules are data,
loaded at scan start, never compiled into the taint engine's logic directly (Principle III).

## Shape

```yaml
- cwe_id: CWE-078
  kind: sink
  pattern:
    call: "os.system"
  description: >
    os.system executes its argument as a shell command; if that argument contains
    unsanitized untrusted data, this is OS Command Injection.

- cwe_id: CWE-078
  kind: sanitizer
  pattern:
    call: "shlex.quote"
  description: >
    shlex.quote escapes shell metacharacters, neutralizing subsequent use in a
    shell-invoking sink.
```

- `cwe_id`: MUST be one of the Phase 1 in-scope CWEs (research.md §2). A rule for a CWE outside
  that list is rejected at load time, not silently ignored — an unrecognized `cwe_id` is a load
  error, since Phase 1's scope is a deliberate boundary, not an oversight.
- `kind`: exactly one of `source`, `propagator`, `sanitizer`, `sink` (data-model.md's closed set).
- `pattern`: a structural match against the parsed IR (function calls, parameter names, literal
  shapes) — never a raw regex over source text, per Principle I ("rather than matching on raw text
  or a bare syntax tree").
- `description`: required, non-empty. Doubles as the audit trail Principle IV requires — a rule
  with no cited real-world basis for existing is a review-time rejection, not merely a style nit.

## Where rules live

Rules ship as data files versioned in the repository (not user-supplied at scan time in Phase 1 —
FR-009's `<PATH>...` argument names *scan targets*, not rule files). A rule-set change is scoped
by research.md §7's semver policy: adding a rule is a MINOR bump; changing a rule's `pattern` in a
way that changes existing scan results for previously-clean code is treated as MAJOR, since it can
silently turn a passing CI gate into a failing one for consumers who pinned a version expecting
stable output.

## Validation a rule-set loader MUST perform before a scan runs

1. Every `cwe_id` is in the Phase 1 scope (research.md §2) — reject the load otherwise.
2. Every `kind` is one of the four enumerated values — reject the load otherwise.
3. Every CWE in scope has at least one `sink` rule and at least one `source` rule — a CWE with no
   sink can never produce a finding, which is a rule-authoring error, not a legitimate empty rule
   set.

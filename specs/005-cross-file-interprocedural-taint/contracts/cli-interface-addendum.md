# Contract Addendum: CLI/Output Interface (Phase 3)

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`

Extends `specs/001-single-function-taint/contracts/cli-interface.md`. Everything there — including
Phase 2's addition of `(in function 'X')` to each `codeFlows` step's `message.text` — is unchanged
except the one item below.

## Each code-flow step's message also names its file

Following the exact precedent Phase 2 set for `function` (`sarif::serialize::finding_to_result`
embeds it into the existing `message.text` field rather than adding a new SARIF field), each step
now also embeds which file it occurred in:

```json
{ "location": { "physicalLocation": { "region": { "startLine": 12 } } },
  "message": { "text": "source: parameter 'user_input' (in function 'validate_and_forward', file 'pkg/utils.py')" } }
```

- Applied uniformly to every step, including single-file findings (Phase 1/2, unaffected in
  substance) — every step of a single-file finding simply names the same file, the same way Phase
  2 already made every step of a single-function finding name the same function. No conditional
  "only show it when it differs" logic — consistent with Phase 2's own additive-field precedent
  (`data-model.md`'s extension notes).
- `physicalLocation.artifactLocation.uri` for a given step is unaffected by this addendum — it
  already exists per Phase 1's contract and MUST correctly point at that step's own file (not the
  finding's top-level file) once a path crosses a file boundary; this was previously untested
  because Phase 1/2 findings were always single-file, so `uri` never needed to vary within one
  finding's `codeFlows` before now.

## Determinism (unchanged)

The existing determinism contract (`001-single-function-taint/contracts/cli-interface.md`) is
unaffected: given byte-identical input files and the same flowscope version, two invocations MUST
still produce byte-identical SARIF output.

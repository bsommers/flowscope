# Quickstart: Cross-File Interprocedural Taint via a Naming Environment

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`

This is a validation guide, not an implementation guide — it proves the feature works end-to-end
once built. See `contracts/` for the exact output-format additions, `data-model.md` for entity
shapes, and Phase 2's own `specs/004-intrafile-function-summaries/quickstart.md` for the baseline
same-file checks this feature must not regress.

## Prerequisites

Same as Phase 2: a Rust stable toolchain (ADR 0002) and a local, pinned-commit clone of
`bsommers/synth` (read-only, never vendored — Technology & Tooling Constraints). No new
prerequisite — this phase adds no new dependency (research.md has no ADR entry, unlike Phase 2's
ADR 0003; the naming environment lives inside the existing engine).

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — cross-file detection via `from x import y` (P1)

A new fixture pair, `tests/fixtures/crossfile/from_import/`:

```python
# entry.py
import os
from utils import run_ping

def entry(host):
    run_ping(host)
```

```python
# utils.py
import os

def run_ping(target):
    os.system(f"ping -c 1 {target}")
```

```bash
./target/release/flowscope scan tests/fixtures/crossfile/from_import/
```

**Expected outcome**: a `CWE-078` finding attributed to `entry` (in `entry.py`) whose `codeFlows`
path starts at `entry`'s parameter `host`, crosses into the call to `run_ping`, and ends at
`run_ping`'s `os.system` call in `utils.py` — each step naming both its function and its file
(spec Acceptance Scenario 1; `contracts/cli-interface-addendum.md`).

## Validate: User Story 1 — cross-file detection via `import x` + attribute call (P1)

A second fixture pair, `tests/fixtures/crossfile/module_import/`:

```python
# entry.py
import utils

def entry(host):
    utils.run_ping(host)
```

```python
# utils.py
import os

def run_ping(target):
    os.system(f"ping -c 1 {target}")
```

```bash
./target/release/flowscope scan tests/fixtures/crossfile/module_import/
```

**Expected outcome**: the same shape of finding as the `from`-import case — confirms the naming
environment resolves a module-level `import` bound to an alias, then an attribute call through it
(research.md #3), not only the `from ... import name` form.

## Validate: User Story 1 — import chain of depth 3 (Acceptance Scenario 4)

`tests/fixtures/crossfile/chain/`: `entry.py` imports from `forward.py`, which imports from
`sink.py`.

```bash
./target/release/flowscope scan tests/fixtures/crossfile/chain/
```

**Expected outcome**: a `CWE-078` finding whose path spans all three files, in call order —
confirms transitive cross-file composition of any depth (spec Acceptance Scenario 4), the same
guarantee Phase 2 already gives within one file.

## Validate: User Story 2 — cross-file sanitization suppresses the finding (P2)

`tests/fixtures/crossfile/sanitized/`: `entry.py` imports and calls `utils.run_ping_safe`, which
applies `shlex.quote` (an existing CWE-078 sanitizer rule) before its own `os.system` call.

```bash
./target/release/flowscope scan tests/fixtures/crossfile/sanitized/
```

**Expected outcome**: no `CWE-078` finding at all — direct cross-file analog of Phase 2's own
sanitizer-composition check.

## Validate: User Story 3 — every step names its file (P3)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/chain/ \
  | jq '.runs[0].results[] | select(.message.text | contains("entry")) | .codeFlows[0].threadFlows[0].locations[] | {uri: .location.physicalLocation.artifactLocation.uri, text: .message.text}'
```

**Expected outcome**: each step's `uri` correctly matches the file that step actually occurred
in — not uniformly the finding's own top-level file — confirming
`contracts/cli-interface-addendum.md`'s per-step `artifactLocation.uri` requirement, not just the
`message.text` embedding.

## Validate: unresolved (external) imports keep Phase 2's existing behavior (FR-008)

```python
# tests/fixtures/crossfile/external_import/entry.py
import os
import shlex  # a real stdlib import, never part of the scanned set

def entry(host):
    os.system(f"ping -c 1 {shlex.quote(host)}")
```

```bash
./target/release/flowscope scan tests/fixtures/crossfile/external_import/entry.py
```

**Expected outcome**: no `CWE-078` finding (`shlex.quote` is already a recognized sanitizer by
name, unaffected by import resolution) and, critically, no coverage-gap notification — an
external/stdlib import must never be treated as a coverage gap (FR-008; spec Edge Cases).

## Validate: import cycle doesn't hang or crash (FR-006)

`tests/fixtures/crossfile/import_cycle/`: `a.py` imports from `b.py` and vice versa, mirroring
Phase 2's mutual-recursion fixture but across files.

```bash
timeout 10 ./target/release/flowscope scan tests/fixtures/crossfile/import_cycle/; echo "exit: $?"
```

**Expected outcome**: completes well within the timeout — confirms the multi-file call graph's
SCC/fixed-point computation (research.md #4) terminates on a cross-file import cycle exactly as
Phase 2's same-file mutual-recursion case does.

## Validate: single-file scan is unaffected (FR-009)

```bash
./target/release/flowscope scan tests/fixtures/interprocedural/multi_hop_chain.py
```

**Expected outcome**: byte-identical output to Phase 2's own quickstart check for this fixture —
scanning one file (with no siblings for its imports, if it had any, to resolve against) produces
exactly Phase 2's existing behavior, unchanged.

## Validate: Phase 1 & 2 regression check (FR-009)

Re-run Phase 2's own quickstart (`specs/004-intrafile-function-summaries/quickstart.md`)
unmodified and confirm identical results to those already recorded there — this feature must not
change any single-file finding's shape, path, or presence.

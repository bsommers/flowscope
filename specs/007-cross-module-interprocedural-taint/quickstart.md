# Quickstart: Cross-Module Interprocedural Taint via a Workspace-Aware Naming Environment

**Feature**: `specs/007-cross-module-interprocedural-taint/spec.md`

A validation guide, not an implementation guide — proves the feature works end-to-end once built.
See `contracts/` for exact resolution rules and `data-model.md` for entity shapes; see Phase 3's
own `specs/005-cross-file-interprocedural-taint/quickstart.md` for the baseline same-directory
checks this feature must not regress.

## Prerequisites

Same as Phase 1-3: a Rust stable toolchain (ADR 0002). No new prerequisite — this phase adds no
new dependency (research.md has no ADR entry, unlike Phase 1's ADR 0002/Phase 2's ADR 0003; the
multi-root resolution logic lives inside the existing engine).

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — cross-package detection via an absolute import (P1)

A new fixture pair, `tests/fixtures/crossmodule/absolute_import/`, laid out as two independent
package roots:

```python
# packages/app/src/entry.py
from utils.helpers import run_ping

def entry(host):
    run_ping(host)
```

```python
# packages/utils/src/utils/helpers.py
import os

def run_ping(target):
    os.system(f"ping -c 1 {target}")
```

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/absolute_import/packages/app/src \
  tests/fixtures/crossmodule/absolute_import/packages/utils/src
```

**Expected outcome**: a `CWE-078` finding attributed to `entry`, whose `codeFlows` path starts at
`entry`'s parameter `host`, crosses into the call to `run_ping`, and ends at `run_ping`'s
`os.system` call — each step naming its package (the `packages/app/src` or `packages/utils/src`
root it came from), file, and function (spec Acceptance Scenario 1;
`contracts/cli-interface-addendum.md`).

## Validate: User Story 1 — `__init__.py` re-export following (Acceptance Scenario 2)

`tests/fixtures/crossmodule/init_reexport/`: `packages/utils/src/utils/__init__.py` contains
`from .helpers import run_ping`; `packages/app/src/entry.py` imports `from utils import run_ping`
(not `from utils.helpers import run_ping`).

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/init_reexport/packages/app/src \
  tests/fixtures/crossmodule/init_reexport/packages/utils/src
```

**Expected outcome**: the same shape of finding as the absolute-import case — confirms the naming
environment follows a package's own `__init__.py` re-export to the real definition
(`contracts/multi-root-resolution-addendum.md` Rule 3), not only a direct submodule import.

## Validate: User Story 1 — namespace-package relative import (Acceptance Scenario 3)

`tests/fixtures/crossmodule/namespace_relative/`: two package roots sharing a common namespace —

```python
# packages/app/src/mycompany/app/handlers.py
from ..utils import run_ping

def entry(host):
    run_ping(host)
```

```python
# packages/utils/src/mycompany/utils/__init__.py
import os

def run_ping(target):
    os.system(f"ping -c 1 {target}")
```

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/namespace_relative/packages/app/src \
  tests/fixtures/crossmodule/namespace_relative/packages/utils/src
```

**Expected outcome**: a `CWE-078` finding spanning both roots — confirms a relative import can
functionally cross into a sibling Package Root via a shared namespace
(`contracts/multi-root-resolution-addendum.md` Rule 2), the capability that falls out of unifying
relative and absolute resolution into one algorithm (research.md #3).

## Validate: User Story 1 — import chain across three packages (Acceptance Scenario 5)

`tests/fixtures/crossmodule/chain/`: three package roots, `app` imports from `forward`, which
imports from `sink`.

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/chain/packages/app/src \
  tests/fixtures/crossmodule/chain/packages/forward/src \
  tests/fixtures/crossmodule/chain/packages/sink/src
```

**Expected outcome**: a `CWE-078` finding whose path spans all three packages, in call order —
confirms any-depth transitive composition (Phase 2/3's existing guarantee) extended across
package boundaries.

## Validate: User Story 2 — cross-package sanitization suppresses the finding (P2)

`tests/fixtures/crossmodule/sanitized/`: `app` imports and calls `utils.run_ping_safe`, which
applies `shlex.quote` before its own `os.system` call.

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/sanitized/packages/app/src \
  tests/fixtures/crossmodule/sanitized/packages/utils/src
```

**Expected outcome**: no `CWE-078` finding at all — direct cross-package analog of Phase 3's own
sanitizer-composition check.

## Validate: User Story 3 — every step names its package (P3)

```bash
./target/release/flowscope scan \
  tests/fixtures/crossmodule/chain/packages/app/src \
  tests/fixtures/crossmodule/chain/packages/forward/src \
  tests/fixtures/crossmodule/chain/packages/sink/src \
  | jq '.runs[0].results[] | .codeFlows[0].threadFlows[0].locations[] | .message.text'
```

**Expected outcome**: each step's message identifies its package (root), file, and function —
confirming `data-model.md`'s `CodeFlowStep.package` extension, not just `file`/`function`.

## Validate: an import into a dependency outside the workspace stays unresolved (FR-010)

```python
# tests/fixtures/crossmodule/external_dependency/packages/app/src/entry.py
import requests  # not part of the scanned workspace - a real third-party package

def entry(host):
    requests.get(host)
```

```bash
./target/release/flowscope scan tests/fixtures/crossmodule/external_dependency/packages/app/src
```

**Expected outcome**: no crash, no coverage-gap notification — an import outside the specified
workspace is handled exactly like Phase 3's existing external-import default (FR-010; this
feature's settled scope boundary, `spec.md`'s Input section).

## Validate: cross-package import cycle doesn't hang or crash (FR-008)

`tests/fixtures/crossmodule/import_cycle/`: package `a` imports from package `b` and vice versa.

```bash
timeout 10 ./target/release/flowscope scan \
  tests/fixtures/crossmodule/import_cycle/packages/a/src \
  tests/fixtures/crossmodule/import_cycle/packages/b/src; echo "exit: $?"
```

**Expected outcome**: completes well within the timeout — confirms the multi-root call graph's
fixed-point computation terminates on a cross-package import cycle exactly as Phase 2/3's own
same-scan cycle fixtures already do.

## Validate: single-package scan is unaffected (FR-014, SC-006)

```bash
./target/release/flowscope scan tests/fixtures/crossfile/chain/
```

**Expected outcome**: byte-identical output to Phase 3's own quickstart check for this fixture —
scanning one package root (with no siblings to resolve against) produces exactly Phase 3's
existing behavior, unchanged.

## Validate: Phase 1-3 regression check (FR-011)

Re-run Phase 3's own quickstart (`specs/005-cross-file-interprocedural-taint/quickstart.md`)
unmodified and confirm identical results to those already recorded there — this feature must not
change any single-package finding's shape, path, or presence.

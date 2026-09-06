# Contract Addendum: CLI Interface — Multi-Package Workspace Scanning

Extends `specs/001-single-function-taint/contracts/cli-interface.md` (the base CLI contract) and
`specs/005-cross-file-interprocedural-taint/contracts/cli-interface-addendum.md` (per-step file
attribution). No new flag, subcommand, or argument is introduced by this feature (research.md #1).

## Invocation (unchanged syntax, extended meaning)

```bash
flowscope scan <path>...
```

Each `<path>` is, as always, either a file or a directory scanned recursively
(`contracts/cli-interface.md`). What changes in this phase: when **more than one** top-level
`<path>` is given, each one is now treated as its own independent **Package Root**
(`data-model.md`) for cross-module import resolution — Phase 3 instead computed one shared
common-ancestor directory (`compute_scan_root`) across all requested paths and used it as the sole
resolution base.

**Example**: a monorepo with two independently installable packages —

```bash
flowscope scan packages/app/src packages/utils/src
```

resolves an import in a file under `packages/app/src/` naming a module under
`packages/utils/src/` (an absolute import, or a relative import that functionally crosses into it
via a shared namespace — `multi-root-resolution-addendum.md`) exactly as it would resolve an
import to a sibling file within one of Phase 3's own single-root scans.

## Output (extended per `data-model.md`'s `CodeFlowStep.package`)

Every `codeFlows` step's message now also identifies which Package Root it belongs to, alongside
Phase 3's existing file and function identification — the same "no step omitted, no step
ambiguous about where it happened" guarantee (FR-012), extended from file-only to package+file.

## Unaffected

- A single-path invocation (`flowscope scan <one-path>`) is unaffected in every respect — exactly
  one Package Root, byte-identical to Phase 3's own output for that same input (FR-014, SC-006).
- `--output`, exit codes, and every other existing flag/behavior from
  `contracts/cli-interface.md` are unchanged.

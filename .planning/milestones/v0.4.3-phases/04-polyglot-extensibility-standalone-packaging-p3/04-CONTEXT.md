# Phase 4: Polyglot Extensibility & Standalone Packaging (P3) - Context

**Gathered:** 2026-10-16
**Status:** Ready for planning
**Mode:** Auto-generated (Infrastructure/Extensibility & Release Synchronization Phase)

<domain>
## Phase Boundary

Enable standalone binary execution from any working directory by embedding default `rules/` YAML packs and `rules/mappings/mitre.json` at compile time, achieve cross-file class/DTO schema parity across Python, TypeScript, and Go, and synchronize all living documentation (`EXT-01`, `EXT-02`).

</domain>

<decisions>
## Implementation Decisions

### Compile-Time Embedded Rule Packs & MITRE Fallback (`EXT-01`)
- Embed all default YAML rule packs (`rules/python/*.yaml`, `rules/javascript/*.yaml`, `rules/golang/*.yaml`) into `src/rules/mod.rs` using `include_str!` (e.g., `pub fn load_embedded_rules() -> Result<RuleSet>` and automatic fallback in `load_rules(dir)` when `dir` is the default `"rules"` or `"rules/..."` path and does not exist on disk).
- Ensure `src/report/mitre.rs` / `src/rules/mod.rs` already embeds or falls back to `include_str!("../../rules/mappings/mitre.json")` when `rules/mappings/mitre.json` is not present in the current working directory.
- Add unit/integration tests proving `load_rules` and `ScanPipeline` succeed when invoked from an arbitrary temporary working directory where `./rules/` does not exist on disk.

### Cross-File Class Hierarchy / DTO Schema Resolution & TypeScript DTO Extraction (`EXT-02`)
- Extend `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` (and `WorldIndex` lookup helpers in `src/engine/`) to resolve imported class definitions, base classes, and DTO schemas across file boundaries using `NamingEnvironment` / `ImportIr` / `ModuleExportMap`.
- In `src/ir/javascript.rs`, extract TypeScript `class_declaration`, `abstract_class_declaration`, and `interface_declaration` field/property signatures (`public_field_definition`, `property_signature`) into `FileIr.class_Defs` (`ClassDefIr` with `ClassFieldDefIr` entries, including decorator metadata like `@Body()`, `@Query()`, `@IsString()`), enabling automatic DTO entrypoint seeding for TypeScript routes and handlers on par with Python (`Pydantic`/`dataclass`) and Go (`struct` tags).
- Add unit and integration tests proving:
  1. Cross-file class inheritance and cross-file DTO schema seeding propagate taint across separate files.
  2. TypeScript `interface` / `class` DTO properties annotated or used as route handler parameters automatically seed taint into downstream sinks.

### Continuous Documentation & Multi-Dimensional Recall Verification (`AGENTS.md` Gate)
- Re-verify all 5 recall dimensions, >85% precision, 100% SARIF flow fidelity, `cargo clippy --all-targets -- -D warnings` (0 warnings), and `cargo test` (100% pass).
- Synchronize living documentation per `AGENTS.md`:
  - `README.md`
  - `docs/CHANGELOG.md`
  - `docs/BACKLOG.md`
  - `docs/RELEASE_NOTES.md`
  - `docs/CLI_REFERENCE.md`
  - `docs/flowscope-one-pager.md`
  - `.planning/PROJECT.md`

### Claude's Discretion
- Exact helper method names on `ClassHierarchyIndex`, `ClassIndex`, `ClassSchemaIndex`, and `RuleSet` provided backwards compatibility with existing tests is preserved.

</decisions>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/rules/mod.rs`: `load_rules`, `load_rules_from_str`.
- `src/report/mitre.rs`: `MitreMapper` (already uses `include_str!("../../rules/mappings/mitre.json")` fallback from Phase 3).
- `src/engine/class_hierarchy.rs`, `src/engine/class_index.rs`, `src/engine/class_schema.rs`, `src/engine/naming.rs`.
- `src/ir/javascript.rs`: Tree-sitter TypeScript/TSX parser (`LANGUAGE_TYPESCRIPT`, `LANGUAGE_TSX`).

### Established Patterns
- `ClassDefIr` and `ClassFieldDefIr` in `src/ir/mod.rs` populated by `src/ir/parser.rs` (Python) and `src/ir/golang.rs` (Go).

### Integration Points
- `src/rules/mod.rs`, `src/engine/class_hierarchy.rs`, `src/engine/class_index.rs`, `src/engine/class_schema.rs`, `src/engine/propagate/schema.rs`, `src/engine/propagate/receiver.rs`, `src/ir/javascript.rs`.

</code_context>

<specifics>
## Specific Ideas

Refer to `docs/ARCHITECTURE_REVIEW.md` sections P3.1 and P3.2 for exact file coordinates and design details.

</specifics>

<deferred>
## Deferred Ideas

None — Phase 4 completes Milestone v0.4.3.

</deferred>

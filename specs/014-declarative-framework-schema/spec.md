# Feature Specification: Declarative Framework Contract Schema & Dynamic Model Packs (Phase 8)

**Feature Branch**: `014-declarative-framework-schema`  
**Created**: 2026-09-08  
**Status**: Planned  
**Input**: Phase 8 of `docs/ROADMAP_DOMAIN_AND_ECOSYSTEM.md`: Declarative Framework Contract Schema v1 & Dynamic Model Packs.

---

## 1. Scope & Motivation

Flowscope's core analysis engine provides interprocedural taint tracking, Control-Dependence Graph (CDG) invariant verification, and asynchronous task queue resolution. Historically, framework detection rules were compiled into static directories or required engine modifications.

To allow security teams, enterprise developers, and the open-source community to model arbitrary Python libraries, internal frameworks, custom ORMs, and async architectures without recompiling the Rust engine, Phase 8 introduces:
1. **Declarative Framework Contract Schema v1**: A rich, validated YAML schema for modeling sources, sinks, sanitizers, propagators, invariants/guards, and task queues.
2. **Dynamic Model Discovery & Loading**: Automatic loading of local models from `.flowscope/models/*.yaml` or user-specified `--models-dir` / `--model` CLI flags during `flowscope scan`.
3. **Model Validation CLI (`flowscope model validate`)**: Pre-flight linting and schema validation for model packs.
4. **Model Inspection CLI (`flowscope model list`)**: Discovery and reporting of active framework models and their rule coverage.

---

## 2. User Scenarios & Acceptance Criteria

### User Story 1 - Authoring and Validating Custom Framework Models (Priority: P1)
A security engineer creates a custom model pack `.flowscope/models/internal_db.yaml` to model their company's proprietary database wrapper. Before running a scan, they validate the file using the CLI.

**Acceptance Scenarios**:
1. **Given** a valid YAML file defining custom sources, sinks, sanitizers, and invariants for `internal_db`, **When** the engineer runs `flowscope model validate .flowscope/models/internal_db.yaml`, **Then** the command outputs validation success and exits with code 0.
2. **Given** a model YAML file with an invalid CWE identifier (e.g. `FOO-123`), unknown kind, or missing required fields, **When** `flowscope model validate` runs, **Then** it prints a detailed, actionable error message highlighting the invalid field and exits with code 1.

---

### User Story 2 - Scanning with Dynamic Local Model Packs (Priority: P1)
A development team places `.flowscope/models/fastapi_custom.yaml` in their repository root. They run `flowscope scan .`.

**Acceptance Scenarios**:
1. **Given** a project containing `.flowscope/models/*.yaml`, **When** `flowscope scan .` runs, **Then** Flowscope automatically discovers and merges the project-local model rules into the engine's active `RuleSet`.
2. **Given** a scan targeting a Python file that calls a custom sink defined in the local model pack, **When** untrusted input reaches that sink, **Then** a SARIF finding is emitted according to the model pack's CWE definition.
3. **Given** a scan specifying `--models-dir /path/to/models` or `--model /path/to/custom.yaml`, **When** `flowscope scan` runs, **Then** the specified models are loaded and applied to the scan.

---

### User Story 3 - Inspecting Active Models (Priority: P2)
A developer wants to know which built-in and external framework models are active in their scan environment.

**Acceptance Scenarios**:
1. **Given** default rules and discovered local models, **When** the user runs `flowscope model list`, **Then** Flowscope displays a table summarizing each model's name, framework, version, rule counts (sources, sinks, sanitizers, invariants), and file origin.

---

## 3. Functional Requirements

- **FR-001**: System MUST support `FrameworkModel` YAML files containing `name`, `version`, `framework`, `description`, `rules`, `invariants`, and `task_queues`.
- **FR-002**: System MUST validate that all `cwe_id` entries match standard CWE notation (`CWE-\d+`).
- **FR-003**: System MUST support CLI subcommand `flowscope model validate <path>...` accepting individual files and recursive directory paths.
- **FR-004**: System MUST support CLI subcommand `flowscope model list` to report loaded model packs and summary counts.
- **FR-005**: `flowscope scan` MUST automatically discover `.flowscope/models/*.yaml` and `.flowscope/models/*.yml` in the current working directory and scanned package roots.
- **FR-006**: `flowscope scan` MUST accept `--models-dir <PATH>` and `--model <PATH>` CLI options to load explicit model definitions.
- **FR-007**: Dynamic models MUST be merged deterministically into the engine's `RuleSet` and task queue resolvers without modifying built-in rules or degrading scan speed.

---

## 4. Success Criteria

- **SC-001**: 100% test pass rate across unit, CLI, and end-to-end integration tests.
- **SC-002**: Zero clippy warnings with `-D warnings` and clean `cargo fmt`.
- **SC-003**: Sub-second execution (< 30 ms) maintained for standard scans with dynamic models loaded.
- **SC-004**: Full compatibility with the evaluation harness and benchmark suites.

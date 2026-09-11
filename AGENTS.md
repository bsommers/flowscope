## Core Architectural Principles

1. **Principle I: Structural Matching Over Raw Text**: All analysis operates strictly on typed Tree-Sitter IR representations, never fragile regex/text scans.
2. **Principle II: Zero-Build & Sub-Second Latency**: The engine must never require compilation, database extraction, or external language runtimes. Keystroke latency must remain sub-15ms; full scans sub-25ms.
3. **Principle III: Closed Taint State Machine**: Detection rules strictly adhere to closed categories (`Source`, `Propagator`, `Sanitizer`, `Sink`, `Invariant`).
4. **Principle IV: Air-Gapped Local Execution**: Core engine, report generators, and LSP daemon operate entirely offline with zero telemetry or network calls.
5. **Principle V: 100% SARIF Flow Fidelity**: Every finding must provide an actionable, step-by-step source-to-sink `codeFlows` dataflow trace.
6. **Principle VI: Continuous Scoring & Multi-Dimensional Recall Re-evaluation**:
   - **Mandatory Re-evaluation Gate**: Whenever a new language frontend (e.g., Python, JS/TS, Go, Java, C#, Rust, PHP), framework model pack, engine capability, or analysis optimization is introduced, precision and recall MUST be re-evaluated across the 5 core recall dimensions:
     1. *Ecosystem Sink Breadth* (Third-party library & driver models)
     2. *Collection & Container Flow Depth* (Comprehensions, higher-order transformers, iterators)
     3. *Class & Instance Mutation State* (Field-sensitivity and lifecycle mutations)
     4. *Dynamic Dispatch & Interface Resolution* (Class hierarchy analysis & interface dispatch)
     5. *Entrypoint & DTO Schema Inference* (Automated route/DTO/event consumer seeding)
   - **No Degradation Policy**: New features must never regress existing language precision (>85%) or flow fidelity (100%).

## Continuous Documentation Synchronization Rule

Whenever a new feature, CLI subcommand, flag, language frontend, rule pack, output format, or integration is created, modified, or completed in Flowscope:

1. **Mandatory Documentation Refresh**: Implementation is **NEVER** considered complete until all relevant documentation is updated in the same milestone or commit.
2. **Standard Documentation Checklist**:
   - **`README.md`**: Update version badges, Quickstart commands, Core Capabilities, and Documentation Sitemap table.
   - **`docs/CLI_REFERENCE.md`**: Document all new subcommands, options, flags, defaults, and examples in the Available Subcommands table and dedicated reference sections.
   - **`docs/RELEASE_NOTES.md`**: Add concise, informative release highlights for the active release version.
   - **`docs/CHANGELOG.md`**: Record changelog entries under `[vX.Y.Z]` adhering to Keep a Changelog format.
   - **`docs/BACKLOG.md`**: Mark completed milestone checkboxes, update the `Last Updated` date and `Current Release`.
   - **`docs/INTEGRATIONS.md`**: Update CI/CD (GitHub Actions, pre-commit) and editor workflow configurations.
   - **`docs/flowscope-one-pager.md`**: Keep architecture summaries, language coverage, and supported CWEs in sync.
   - **`editors/cursor-vscode/`**: Keep extension `package.json` and `README.md` synchronized with latest CLI flags.
3. **Relative Path Hygiene**: Never use absolute machine paths (e.g., `/home/...` or `file:///home/...`). All links must use clean relative paths.
4. **Verification & Dual-Remote Sync**:
   - Run `cargo clippy --all-targets -- -D warnings` (0 warnings).
   - Run `cargo test` (100% passing).
   - Sync both authoritative `upstream` (`bsommers/flowscope`) and organizational `origin` (`nonontic/flowscope`) via `./scripts/sync_repo.sh`.

# Antigravity Workspace Guidelines for Flowscope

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

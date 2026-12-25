---
status: v0.5.0 released; v0.6.0 in progress (LANG-01 Java)
next: Discuss and plan Phase 13 (LANG-01 Java)
---

# Handoff — v0.5.0 release cut — 2026-12-25

**Status:** `v0.5.0` shipped. The release commit is the one tagged `v0.5.0`. `v0.6.0` (`LANG-01` Java frontend) has not started.

## Done (with evidence)

- The three pre-release caveats are closed:
  - Phase 6 latency: `2e30cad` (`perf(engine): parallelize pipeline, filter active taint CWEs, and compact cache`).
  - Phase 7 sample size: `f294cef` (`feat(eval): expand real-CVE ground truth to n=24 (6 per language)`).
  - Phase 10 rescore: `eval/results/bench-summary.json` at `bsommers/synth@3e4e66f`, in the release commit.
- Both caveat commits were replayed onto `upstream/master` at `e6f524a`, which had gained `.github/CODE_OF_CONDUCT.md` and `.github/CONTRIBUTING.md` on 2026-12-23. Their earlier local SHAs `790a50b` and `541c246` are not the remote history.
- The release commit bumps every tracked version literal from `0.4.6` to `0.5.0`, dates the changelog entry `[v0.5.0] - 2026-12-25`, adds the `v0.5.0` section to `docs/RELEASE_NOTES.md`, and regenerates the README and `docs/BENCHMARK_REPORT.md` benchmark blocks from the rescore.
- The README banner `assets/flowscope-banner.png` is re-rendered with Inkscape from `assets/flowscope-banner.svg` (`inkscape <svg> --export-type=png -w 1280 -h 640`). It had shown `v0.4.5` and `PRECISION 87.9%`; it now shows `v0.5.0` and `SYNTH PRECISION 77.0%`.
- The release date everywhere is the tag date, `2026-12-25`. The release prep was written on 2026-12-09 and was not committed, pushed, or tagged until 2026-12-25.
- Gates run on the release tree on 2026-12-25 (Linux x86_64, `cargo 1.100.0`), all exit 0:
  - `cargo clippy --all-targets -- -D warnings`: no lint warnings. Cargo prints one manifest note, `package.homepage is redundant with package.repository`, which is not a lint.
  - `cargo test`: 660 passed, 0 failed, 0 ignored across 178 test binaries.
  - `python3 eval/harness.py probes --check`: `60/60`.
  - `python3 eval/harness.py bench-summary --check` against the pinned synth checkout: no drift. This is the step that failed in `bench.yml` on `bsommers/flowscope` at `cd5fb2d`, where the synth pin was `3e4e66f` and the committed summary was still the `9e90d89a` rescore.
  - `python3 eval/harness.py bench-render --check`, `python3 eval/harness.py check-claims`, `scripts/check_planning_sync.sh`, `scripts/check_version_sync.sh v0.5.0`.
  - `pytest -q eval/tests`: 117 passed, 1 skipped.

## Do not redo

- Do not force-push. Do not change the MCC true-negative formula.
- Put the cargo target on disk, not in `/tmp`. Do not run `cargo fmt --all`.
- Planning text keeps `v0.4.4–v0.4.6` shipped, `v0.5.0` shipped, and `v0.6.0` in progress. `scripts/check_planning_sync.sh` enforces it.
- Push tags one at a time by name, never with `--tags`. The local tags `v0.4.2`–`v0.4.6` predate the history rewrite and do not match the tags on the remotes.
- `scripts/sync_repo.sh` pulls from `upstream` and pushes to `origin` only. Pushing to `upstream` is a separate `git push upstream master`.
- `bench.yml` runs on one shared self-hosted runner. Push to one repo, let its run finish, then push to the other.

## Open items

- **Release binaries (uploaded 2026-12-25).** The `v0.5.0` GitHub release exists on `bsommers/flowscope` and `nonontic/flowscope` with 18 assets each. How it was done, for next time:
  - `./scripts/package_release.sh --all-targets` (build only, 2 minutes on Linux x86_64 with `cargo-zigbuild` and zig `0.17.0`), then checks, then `gh release create v0.5.0 dist/flowscope-v0.5.0-* dist/install.sh dist/install.ps1 --repo <repo> --verify-tag --title "Flowscope v0.5.0" --notes-file <excerpt>` per repo.
  - The script's `--both` flag was not used because it posts the whole of `docs/RELEASE_NOTES.md` as the release body. The body is the Executive Summary and Highlights of the `v0.5.0` section, with the three relative doc links rewritten to `https://github.com/<repo>/blob/v0.5.0/docs/...`.
  - Checks before upload: all 8 `.sha256` files verify; `file` reports the expected format for each target; `flowscope --version` prints `flowscope 0.5.0` for the x86_64 gnu and musl binaries and for the Windows executable under Wine; `eval/harness.py probes --check --flowscope-bin <packaged binary>` passes for the x86_64 gnu and musl binaries. The aarch64 Linux and both macOS binaries were not executed.
  - Checks after upload: asset digests on both repos equal the local `dist/` digests; `scripts/install.sh --dir <scratch dir>` resolves `v0.5.0` from `bsommers/flowscope`, verifies the SHA-256, and installs a binary that prints `flowscope 0.5.0`.
  - `release.yml` is still disabled on both repos, so the next release needs the same manual run and the owner's go-ahead.
- **Build paths in binaries.** Release binaries embed the build user's cargo registry path in panic locations because the build does not pass `--remap-path-prefix`.
- **Report links.** The report templates compiled into the binary link to `nonontic/flowscope`, which is private; `bsommers/flowscope` is the public repo.
- **macOS cross-link warning.** Both Apple targets print `invoking "xcrun" ... failed` during the build. The link still succeeds through zig.
- **`scripts/install.ps1` byte-order mark.** A UTF-8 byte-order mark appeared at the start of the file during release prep with no recorded reason. It was left out of the release because it was not tested on Windows and the installer is run with `irm ... | iex`. The file has two non-ASCII `✓` characters, so decide deliberately: either test the mark on Windows PowerShell 5.1 and 7, or replace the two characters with ASCII.
- **Cargo manifest note.** `package.homepage` duplicates `package.repository` in `Cargo.toml`.
- **CI runners.** Both self-hosted `bench.yml` runners were offline on 2026-12-25, so `bench.yml` has not run on the release commit. When the runner VM is started, run it for one repo at a time.
- **Banner figure.** The `77.0%` in `assets/flowscope-banner.svg` is hand-maintained; re-render the PNG after each rescore. `assets/flowscope-logo.png` was not re-rendered and may still carry an older version pill.
- **Locale.** `scripts/check_planning_sync.sh` needs a UTF-8 locale. Under the `C` locale its `[-–]` bracket does not match the en dash and every `v0.4.4–v0.4.6` check fails.

## Next

1. `git status -sb && git describe --tags` — expect a clean `master` one docs-only commit past `v0.5.0` (`v0.5.0-1-g…`), matching both remotes.
2. `gh release view v0.5.0 --repo bsommers/flowscope` and the same for `nonontic/flowscope` — expect 18 assets on each.
3. Start `LANG-01`: `/gsd-discuss-phase 13`, then `/gsd-plan-phase 13`. No phase directory, context, or plan exists yet. The synth `java` and `java-spring` corpora already exist.

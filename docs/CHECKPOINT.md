---
status: v0.5.0 shipped; v0.6.0 in progress (LANG-01 Java)
next: Discuss and plan Phase 13 (LANG-01 Java)
---

# Session Checkpoint & Handoff State

**Date:** 2026-12-25  
**Branch:** `master`, one docs-only commit past the tag `v0.5.0`.  
**Status:** `v0.4.4–v0.4.6` shipped; `v0.5.0` shipped (Phases 5–12 complete, Phase 6 latency / Phase 7 `n=24` / Phase 10 `@3e4e66f` rescore closed); `v0.6.0` in progress (`LANG-01` Java).

---

## Current state (2026-12-25)

- **Maintained copy:** [`.planning/CHECKPOINT.md`](../.planning/CHECKPOINT.md) is the maintained copy; [`.planning/ROADMAP.md`](../.planning/ROADMAP.md) and [`.planning/STATE.md`](../.planning/STATE.md) are canonical.
- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02); `v0.5.0` shipped (`2026-12-25`).
- **Active milestone:** `v0.6.0` (`LANG-01` Java frontend) is in progress. Phase 13 has no phase directory, context, or plan yet.

---

## 1. Goal & User Decisions (Verbatim)

1. `/code-review xhigh` on the v0.4.6 release commit, then: **"yes fix 2-8"**
2. Commit, and look at the CWE-434 test: **"yes"**
3. **"push to both remotes; tell me how to setup SYNTH_TOKEN; then upload release"**
4. **"checkpoint"**
5. **"execute manual gate 05-08 (.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-08-PLAN.md) from docs/CHECKPOINT.md: authorize committing/pushing 05-01–05-07"**

6. **"what's next? where did we leave off?"**, then, to the offer to run the gates, commit the release prep, push `master` to both remotes, and tag `v0.5.0`: **"yes, finish the v0.5.0 release"**

7. **"fix the banner image too"** (the README banner showed `v0.4.5` and `PRECISION 87.9%`)

8. To the offer to build the release binaries for all seven targets on the local machine and upload them as the `v0.5.0` GitHub release on both repos: **"yes, build and upload the release binaries"**

9. To the offer to commit the four handoff files and push `master` to both repos: **"yes, commit and push the handoff files"**

Authorizations above were single-use (commit, push, release upload). Re-confirm before any further commit, push, or release action. Item 6 named the release commit, the push to both remotes, and the tag. Item 8 named the binary build and the upload to both repos. Item 9 named the commit and push of the four handoff files only.

---

## 2. Done & Verified

- **Phase 5 (`05-01`–`05-08`, closed at `305e518`)**:
  - `probe-gate.yml` (`Probe Gate & Docs Honesty`) green on `bsommers/flowscope` and `nonontic/flowscope`.
  - `SYNTH_TOKEN` active on both repos; `bench.yml` green at `8b94d8a` on `bsommers/flowscope` (run `46800174497`, stability mean `13.28 ms`, `bench-summary: PASS`) and `nonontic/flowscope` (run `46800298220`, stability mean `11.90 ms`, `bench-summary: PASS`). Evidence: `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-OPS-EVIDENCE.md`.
- **Phase 6 (`b5269a3`, latency closed in `2e30cad`)**:
  - `Expr::Other` / `Stmt::Other` taint propagation + Python/JS/Go lowering fixes (`FRONT-02..05`). Probe gate raised from `16/60` to `59/60` (`60/60` after Phase 8). Engine parallelization (`FRONT-06`) brought release-binary medians to `7.47 ms` on `tests/fixtures/interprocedural/`, `17.63 ms` on the 60-probe suite, `26.80 ms` on `tests/fixtures/corpus/`, and `54.5–200.1 ms` on the 242–331-file `synth@3e4e66f` corpora.
- **Phase 7 (`a9d5437`, expanded in `f294cef`)**:
  - `eval/real_cve.py` + `flowscope compare --score-flow-aware` across 24 pinned CVE entries, 6 per language (pooled P=`0.0465`, R=`0.0833`, MCC=`-0.7879`, `sample_size_too_small_for_headline: false`).
- **Phase 8 (`fc57d2b`, complete)**:
  - Go/JS/TS rules for CWE-020/434/502/918 (+ Go CWE-094), language × CWE parity test, `subprocess.check_output` arg-list match (`60/60` probes), Go taint-CWE recall `13/34 -> 27/34` (`0.4667 -> 0.5714` precision).
- `v0.4.6` GitHub release (18 assets uploaded 2026-11-08).
- **`v0.5.0` release (2026-12-25)**: version literals `0.4.6 -> 0.5.0`, changelog `[v0.5.0] - 2026-12-25`, `docs/RELEASE_NOTES.md` `v0.5.0` section, synth rescore at `bsommers/synth@3e4e66f` (pooled P=`0.7702`, R=`0.3657`, MCC=`+0.2813`). Clippy, `cargo test`, the 60-probe gate, `bench-summary --check`, `bench-render --check`, `check-claims`, both sync scripts, and `pytest -q eval/tests` exited 0 on the release tree. Counts are in [`HANDOFF.md`](HANDOFF.md).
- **`v0.5.0` GitHub release (2026-12-25)**: 18 assets (7 targets plus the `x86_64-pc-windows-msvc` alias, each with a `.sha256`, and both installers) are published on `bsommers/flowscope` and `nonontic/flowscope`, built from the commit tagged `v0.5.0`. Asset digests on both repos match the local `dist/` files. Evidence is in [`HANDOFF.md`](HANDOFF.md).

## 3. Working-Tree State

- `master`, one docs-only commit past the tag `v0.5.0`. The tagged commit follows `2e30cad` and `f294cef`, which were replayed onto `upstream/master` at `e6f524a` after that branch gained `.github/CODE_OF_CONDUCT.md` and `.github/CONTRIBUTING.md` on 2026-12-23. Do not force-push. Older local SHAs such as `55fde01`, `790a50b`, and `541c246` are not the remote history.
- `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`; `tests/fixtures/synth` is clean on `master` at `3e4e66f` (synced with `origin/master`).
- Put the cargo target on disk, not in `/tmp`. Do not run `cargo fmt --all`.
- `target/release/flowscope` on the packaging machine is a stale `0.4.6` build. `package_release.sh` builds with `--target`, so the current host binary is `target/x86_64-unknown-linux-gnu/release/flowscope`. Pass that path to `--flowscope-bin`.
- No background builds or watchers were running. The Phase 12 measurement used local Ollama `qwen2.5-coder:7b`.

## 4. Dead Ends & Facts Worth Keeping

- Default `gh` CLI profile (`nonont1010`) gets HTTP 404 on both private repos; use `GH_CONFIG_DIR="$HOME/.config/gh-bsommers"` for `gh` commands against `bsommers/flowscope` and `nonontic/flowscope`.
- `bsommers/flowscope` is public (checked 2026-12-25), so its release URLs resolve anonymously once assets are uploaded. `nonontic/flowscope` is private; installs from it need `gh` auth or `GH_TOKEN`.
- `scripts/sync_repo.sh` pulls from `upstream` and pushes to `origin` only. Pushing to `upstream` is a separate `git push upstream master`.
- The local tags `v0.4.2`–`v0.4.6` predate the history rewrite and do not match the tags on the remotes. Push tags one at a time by name, never with `--tags`.
- `release.yml` is `disabled_manually` on both repos; releases since v0.4.2 have been uploaded manually.
- The x86_64 gnu binary needs glibc >= 2.39; musl builds cover older systems.
- CWE-022 skips write-mode `open`, so a tainted directory on a file write is not reported by any rule (`rules/python/cwe-434.yaml`).
- Concurrent `bench.yml` jobs on the shared self-hosted VM runner corrupted the guest Rust toolchain; run one repo at a time.

## 5. Open Items & Next Command

- **Phase 9 (`MODEL-01..05`)**: Landed. Scan and fix default to `--source-mode framework`. Synth rescore (`all-params`, `bsommers/synth@9e90d89a`): pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, MCC +0.1392 → +0.2140. Real-CVE n=6: precision 0.2857 → 0.1667, recall 0.3333 unchanged, MCC −0.1627 → −0.5000.
- **Phase 10 (`SYNTH-01..02`)**: Written in the gitignored synth checkout. Five framework mirrors are 39 vulnerable and 39 safe. The nine taint CWEs in python, javascript, typescript, and go have the `vuln_01`..`08` / `safe_01`..`08` matrix. `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- **Phase 11 (`LLM-01..03`, `LLM-06`, `MODEL-06`)**: In `cd5fb2d`, pushed to both remotes. `flowscope scan` does not call the layer. `flowscope llm verdict` caches by finding, code context, model, and prompt version. Ollama is the default local provider. Mined YAML stays unloaded until `flowscope-mined-unreviewed: true` is removed. See `docs/LLM.md`.
- **Phase 12 (`LLM-04`, `LLM-05`)**: In the same commit. `flowscope llm detect` covers CWE-862, 863, 306, 287, 269, 352, and 276 using `context.rs` slices (`9/14 = 0.6429` Python gold detection rate, `precision 0.2571`, `TN 4/11`, `MCC -0.2584`). `flowscope llm triage` annotates SARIF under `properties["flowscope.llmTriage"]` without deleting findings (`n=6` real-CVE feasibility set: precision `0.1667 -> 0.1818` (`+0.0151`), recall `0.3333` (`0.0000` loss), MCC `-0.5000 -> -0.4848`). With the layer off, `flowscope scan` omits result `properties`.
- **Release binaries:** uploaded 2026-12-25 (see section 2). `release.yml` is still disabled, so each release needs a manual `./scripts/package_release.sh --all-targets` run and the owner's go-ahead for the upload. The script's `--both` flag posts the whole of `docs/RELEASE_NOTES.md` as the release body; `v0.4.6` and `v0.5.0` used an excerpt instead (see [`HANDOFF.md`](HANDOFF.md)).
- **`scripts/install.ps1` byte-order mark:** a UTF-8 byte-order mark appeared in the file during release prep with no recorded reason and was left out of the release. See [`HANDOFF.md`](HANDOFF.md).
- Put the cargo target on disk, not in `/tmp`.
- Former Synth Corpus Expansion Phases 2–3 remain re-scoped into `v0.5.0` Phase 10.

## 6. Next Steps

1. `git status -sb && git describe --tags` — expect a clean `master` one docs-only commit past `v0.5.0` (`v0.5.0-1-g…`), matching both remotes.
2. `gh release view v0.5.0 --repo bsommers/flowscope`, then the same for `nonontic/flowscope` — expect 18 assets on each.
3. Start `LANG-01` (Java): `/gsd-discuss-phase 13`, then `/gsd-plan-phase 13`. Do not force-push.

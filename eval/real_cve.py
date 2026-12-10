"""Real-world CVE ground-truth scorer (TRUTH-01, -02, -04, -05, Phase 7).

Scores Flowscope against `data/real_cve/manifest.json`'s pinned vulnerable/fixed-commit CVE
pairs for Python, JavaScript, TypeScript, and Go, and publishes per-language precision/recall/
MCC. This module and `src/report/compare.rs` use the *same* flow-aware matching function
(TRUTH-02: a scanner finding counts as a hit when any step of its SARIF `codeFlows` — not just
its primary location — reaches the gold line) — not two independent reimplementations of it.

`score_language` below never recomputes TP/FP/FN itself: it shells out to
`flowscope compare --score-flow-aware --gold <gold.json> --scan <scanner.sarif>`, which calls
`report::score_flow_aware` in `src/report/compare.rs` directly. TRUTH-04 is satisfied by
construction, not by an independent-reimplementation-plus-divergence-check (contrast
`bench_summary.py`'s pre-existing synth-corpus cross-check, which this module does not touch or
replace — see 07-SUMMARY.md's "Phase 5 bench-summary scorer agreement" note).

Determinism (TRUTH-05): `build_real_cve_summary`'s output contains no timestamps and no network
calls; `fetch.py` is the only network-touching script in this feature (Principle IV).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from typing import Any, Callable

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATA_DIR = os.path.join(_HERE, "data", "real_cve")
_MANIFEST_PATH = os.path.join(_DATA_DIR, "manifest.json")
_FIXTURES_DIR = os.path.join(_DATA_DIR, "fixtures")

GOLD_MATCH_LINE_TOLERANCE = 3  # must equal compare.rs's GOLD_MATCH_LINE_TOLERANCE (TRUTH-04)

LANGUAGES: tuple[str, ...] = ("python", "javascript", "typescript", "go")


def load_manifest(manifest_path: str | None = None) -> dict[str, Any]:
    path = manifest_path or _MANIFEST_PATH
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def entries_for_language(manifest: dict[str, Any], language: str) -> list[dict[str, Any]]:
    return [e for e in manifest["entries"] if e["language"] == language]


def _rules_dir_for_language(repo_root: str, language: str) -> str:
    mapped = "javascript" if language in ("typescript", "tsx") else language
    return os.path.join(repo_root, "rules", mapped)


def gold_for_language(manifest: dict[str, Any], language: str) -> list[dict[str, Any]]:
    """Builds the `[{"uri", "start_line", "cwe_id"}, ...]` gold list `score_flow_aware` expects,
    with `uri` matching exactly what `flowscope scan fixtures/<language>` reports (a path
    relative to `fixtures/<language>`, i.e. `fixture_path` with the `"<language>/"` prefix
    stripped)."""
    prefix = f"{language}/"
    gold = []
    for e in entries_for_language(manifest, language):
        fixture_path = e["fixture_path"]
        assert fixture_path.startswith(prefix), f"{fixture_path} must live under {prefix}"
        gold.append(
            {
                "uri": fixture_path[len(prefix) :],
                "start_line": e["start_line"],
                "cwe_id": e["cwe_id"],
            }
        )
    return gold


def run_scan_sarif(flowscope_bin: str, repo_root: str, language: str) -> dict[str, Any]:
    """Runs `flowscope scan .` with `cwd=fixtures/<language>` over both that language's `vuln/`
    and `fix/` fixtures in one pass, so a finding that survives in the *fixed* commit's file
    counts as a false positive against the same gold list (no separate "safe" scoring path) —
    the same single-combined-scan design `run_scan_sarif` in `bench_summary.py` uses for the
    synth corpus's `vuln_*`/`safe_*` pairs. `cwd` is the language directory itself (not
    `data/real_cve`) so SARIF URIs come out as `vuln/<id>/<file>`, matching `gold_for_language`."""
    env = os.environ.copy()
    env["FLOWSCOPE_RULES_DIR"] = _rules_dir_for_language(repo_root, language)
    # The scanner writes a function-summary cache next to the working directory.
    # Keep that out of the fixture tree so a scoring run does not alter the dataset.
    env["FLOWSCOPE_CACHE_DIR"] = tempfile.mkdtemp(prefix="flowscope-real-cve-")
    lang_dir = os.path.join(_FIXTURES_DIR, language)
    proc = subprocess.run(
        [flowscope_bin, "scan", "--source-mode", "all-params", ".", "--no-banner"],
        cwd=lang_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"flowscope scan {lang_dir} failed (exit={proc.returncode}): {proc.stderr.strip()}"
        )
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"flowscope scan {lang_dir} returned non-object JSON")
    return data


def score_flow_aware(
    flowscope_bin: str,
    gold: list[dict[str, Any]],
    scanner_sarif: dict[str, Any],
    tolerance: int = GOLD_MATCH_LINE_TOLERANCE,
) -> dict[str, Any]:
    """Calls `flowscope compare --score-flow-aware` — the single shared matching function
    (TRUTH-04) — via its JSON CLI contract, writing `gold`/`scanner_sarif` to temp files and
    reading the metrics JSON it prints back."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    ) as gf:
        json.dump(gold, gf)
        gold_path = gf.name
    with tempfile.NamedTemporaryFile(
        "w", suffix=".sarif.json", delete=False, encoding="utf-8"
    ) as sf:
        json.dump(scanner_sarif, sf)
        scan_path = sf.name
    try:
        proc = subprocess.run(
            [
                flowscope_bin,
                "compare",
                "--score-flow-aware",
                "--gold",
                gold_path,
                "--scan",
                scan_path,
                "--tolerance",
                str(tolerance),
                "--format",
                "json",
                "--no-banner",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"flowscope compare --score-flow-aware exited {proc.returncode}: {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout)
    finally:
        os.unlink(gold_path)
        os.unlink(scan_path)


def _round4(val: float) -> float:
    return round(float(val), 4)


def score_language(
    flowscope_bin: str,
    repo_root: str,
    manifest: dict[str, Any],
    language: str,
    scan_fn: Callable[[str, str, str], dict[str, Any]] | None = None,
    score_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    gold = gold_for_language(manifest, language)
    scn_runner = scan_fn or run_scan_sarif
    scorer = score_fn or score_flow_aware

    scanner_sarif = scn_runner(flowscope_bin, repo_root, language)
    n_fix_entries = len(entries_for_language(manifest, language))
    metrics = scorer(flowscope_bin, gold, scanner_sarif, GOLD_MATCH_LINE_TOLERANCE)

    return {
        "n_entries": len(gold),
        "tp": metrics["true_positives"],
        "fp": metrics["false_positives"],
        "fn": metrics["false_negatives"],
        "tn": metrics["true_negatives"],
        "precision": _round4(metrics["precision"]),
        "recall": _round4(metrics["recall"]),
        "f1": _round4(metrics["f1_score"]),
        "mcc": _round4(metrics["mcc"]),
        "ground_truth_total": metrics["ground_truth_total"],
        "scanner_alerts_total": metrics["scanner_alerts_total"],
        "n_fix_entries_scanned": n_fix_entries,
        "sample_size_too_small_for_headline": len(gold) < 5,
    }


def build_real_cve_summary(
    flowscope_bin: str,
    repo_root: str,
    languages: list[str] | None = None,
    manifest_path: str | None = None,
    scan_fn: Callable[[str, str, str], dict[str, Any]] | None = None,
    score_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Builds the deterministic real-CVE benchmark summary (TRUTH-05): per-language and pooled
    precision/recall/MCC, with no timestamp and no network access in this function itself."""
    manifest = load_manifest(manifest_path)
    langs = list(languages) if languages else list(LANGUAGES)

    lang_results: dict[str, dict[str, Any]] = {}
    total_tp = total_fp = total_fn = total_tn = 0
    for language in langs:
        entries = entries_for_language(manifest, language)
        if not entries:
            continue
        result = score_language(flowscope_bin, repo_root, manifest, language, scan_fn, score_fn)
        lang_results[language] = result
        total_tp += result["tp"]
        total_fp += result["fp"]
        total_fn += result["fn"]
        total_tn += result["tn"]

    # Pooled precision/recall/MCC across every language (same formulas `metrics.py` uses).
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    mcc_denom = (total_tp + total_fp) * (total_tp + total_fn) * (total_tn + total_fp) * (total_tn + total_fn)
    if mcc_denom > 0:
        mcc = max(-1.0, min(1.0, (total_tp * total_tn - total_fp * total_fn) / mcc_denom**0.5))
    else:
        mcc = 0.0

    total_entries = sum(r["n_entries"] for r in lang_results.values())

    sample_note = (
        (
            f"{total_entries} manifest entries across {len(lang_results)} languages "
            "(1-2 per language) is a feasibility-scale real-world benchmark, not a "
            "statistically powered one; see 07-SUMMARY.md."
        )
        if total_entries < 20
        else (
            f"{total_entries} manifest entries across {len(lang_results)} languages "
            "(>= 5 per language; Phase 7 expanded real-CVE set)."
        )
    )

    return {
        "schema_version": 1,
        "dataset": "real_cve",
        "matching_rule": "flow_aware (TRUTH-02): any codeFlows step, not just the primary location, counts",
        "gold_match_line_tolerance": GOLD_MATCH_LINE_TOLERANCE,
        "languages": dict(sorted(lang_results.items())),
        "pooled": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": _round4(precision),
            "recall": _round4(recall),
            "f1": _round4(f1),
            "mcc": _round4(mcc),
        },
        "sample_size_too_small_for_headline": total_entries < 20,
        "sample_size_note": sample_note,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Score Flowscope against the real-CVE ground truth")
    parser.add_argument("--flowscope-bin", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    summary = build_real_cve_summary(args.flowscope_bin, args.repo_root)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())

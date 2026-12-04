"""Phase 12 evaluation harness: LLM-04 semantic auth detectors & LLM-05 annotate-only FP triage."""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import real_cve  # noqa: E402

AUTH_FAMILY_CWES: tuple[str, ...] = (
    "CWE-269",
    "CWE-276",
    "CWE-287",
    "CWE-306",
    "CWE-352",
    "CWE-862",
    "CWE-863",
)

_GOLD_MARKER_RE = re.compile(r"^([ \t]*)#\s*GOLD:.*$", re.IGNORECASE)


def sanitize_source_for_eval(source: str) -> str:
    """Replaces `# GOLD:...` lines with `#` while preserving exact 1-based line numbers."""
    out_lines: list[str] = []
    for line in source.splitlines():
        m = _GOLD_MARKER_RE.match(line)
        if m:
            out_lines.append(f"{m.group(1)}#")
        else:
            out_lines.append(line)
    suffix = "\n" if source.endswith("\n") else ""
    return "\n".join(out_lines) + suffix


def _round4(value: float) -> float:
    return round(float(value), 4)


def _compute_mcc(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if denom <= 0:
        return 0.0
    val = (tp * tn - fp * fn) / (denom**0.5)
    return _round4(max(-1.0, min(1.0, val)))


def load_python_auth_benchmark(
    repo_root: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Loads the 14 Python auth-family gold findings and their paired files (vuln + negative)."""
    corpus_root = Path(repo_root) / "tests" / "fixtures" / "synth"
    gold_path = corpus_root / "corpus" / "python" / "gold.sarif.json"
    with gold_path.open("r", encoding="utf-8") as f:
        gold_doc = json.load(f)

    gold_entries: list[dict[str, Any]] = []
    auth_dirs: set[Path] = set()
    for result in gold_doc["runs"][0]["results"]:
        rule_id = result["ruleId"]
        if rule_id not in AUTH_FAMILY_CWES:
            continue
        loc = result["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        line = int(loc["region"]["startLine"])
        gold_entries.append({"uri": uri, "start_line": line, "cwe_id": rule_id})
        auth_dirs.add((corpus_root / uri).parent)

    files: list[dict[str, Any]] = []
    for folder in sorted(auth_dirs):
        for py_file in sorted(folder.glob("*.py")):
            rel_uri = py_file.relative_to(corpus_root).as_posix()
            is_negative = py_file.name.startswith("negative_")
            files.append(
                {
                    "abs_path": py_file,
                    "uri": rel_uri,
                    "is_negative": is_negative,
                }
            )
    return gold_entries, files


def stage_neutral_eval_files(
    files: list[dict[str, Any]], staging_dir: Path
) -> dict[str, str]:
    """Copies files under neutral names (`case_01.py`...) with GOLD comments stripped.

    Returns a mapping from staged file path string -> original gold URI.
    """
    staged_to_uri: dict[str, str] = {}
    for idx, item in enumerate(files, start=1):
        staged = staging_dir / f"case_{idx:02d}.py"
        raw = Path(item["abs_path"]).read_text(encoding="utf-8")
        staged.write_text(sanitize_source_for_eval(raw), encoding="utf-8")
        staged_to_uri[str(staged)] = item["uri"]
        staged_to_uri[staged.name] = item["uri"]
    return staged_to_uri


def remap_sarif_uris(
    sarif_doc: dict[str, Any], uri_map: dict[str, str]
) -> dict[str, Any]:
    """Remaps neutral staged file URIs in SARIF back to canonical corpus URIs."""
    remapped = copy.deepcopy(sarif_doc)
    for run in remapped.get("runs", []):
        for result in run.get("results", []):
            for loc in result.get("locations", []):
                art = loc.get("physicalLocation", {}).get("artifactLocation", {})
                uri = art.get("uri", "")
                if uri in uri_map:
                    art["uri"] = uri_map[uri]
                elif Path(uri).name in uri_map:
                    art["uri"] = uri_map[Path(uri).name]
            for cf in result.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    for tfl in tf.get("locations", []):
                        art = (
                            tfl.get("location", {})
                            .get("physicalLocation", {})
                            .get("artifactLocation", {})
                        )
                        uri = art.get("uri", "")
                        if uri in uri_map:
                            art["uri"] = uri_map[uri]
                        elif Path(uri).name in uri_map:
                            art["uri"] = uri_map[Path(uri).name]
    return remapped


def run_llm_detect(
    flowscope_bin: str,
    target_path: Path,
    provider: str,
    model: str | None,
    cache_dir: Path,
) -> dict[str, Any]:
    cmd = [
        flowscope_bin,
        "llm",
        "detect",
        str(target_path),
        "--provider",
        provider,
        "--cache-dir",
        str(cache_dir),
        "--no-banner",
    ]
    if model:
        cmd.extend(["--model", model])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"flowscope llm detect failed (exit={proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def run_llm_triage(
    flowscope_bin: str,
    sarif_doc: dict[str, Any],
    source_root: Path,
    provider: str,
    model: str | None,
    cache_dir: Path,
) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(
        "w", suffix=".sarif.json", delete=False, encoding="utf-8"
    ) as sf:
        json.dump(sarif_doc, sf)
        sarif_path = sf.name
    try:
        cmd = [
            flowscope_bin,
            "llm",
            "triage",
            "--sarif",
            sarif_path,
            "--source-root",
            str(source_root),
            "--provider",
            provider,
            "--cache-dir",
            str(cache_dir),
            "--no-banner",
        ]
        if model:
            cmd.extend(["--model", model])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"flowscope llm triage failed (exit={proc.returncode}): {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout)
    finally:
        os.unlink(sarif_path)


def filter_sarif_by_triage_verdict(sarif_doc: dict[str, Any]) -> dict[str, Any]:
    """Builds a scoring-only view dropping results triaged as `false_positive`.

    The annotated SARIF emitted by `flowscope llm triage` itself always keeps every finding.
    """
    filtered = copy.deepcopy(sarif_doc)
    for run in filtered.get("runs", []):
        kept = []
        for result in run.get("results", []):
            verdict = (
                result.get("properties", {})
                .get("flowscope.llmTriage", {})
                .get("verdict")
            )
            if verdict != "false_positive":
                kept.append(result)
        run["results"] = kept
    return filtered


def verify_annotate_only_invariant(
    raw_sarif: dict[str, Any], triaged_sarif: dict[str, Any]
) -> None:
    raw_results = raw_sarif["runs"][0]["results"]
    triaged_results = triaged_sarif["runs"][0]["results"]
    if len(triaged_results) != len(raw_results):
        raise AssertionError(
            f"triage changed result count: {len(raw_results)} -> {len(triaged_results)}"
        )
    for idx, res in enumerate(triaged_results):
        meta = res.get("properties", {}).get("flowscope.llmTriage")
        if not isinstance(meta, dict):
            raise AssertionError(f"result[{idx}] missing flowscope.llmTriage property")
        for key in ("verdict", "model", "cacheKey", "promptVersion", "fromCache"):
            if key not in meta:
                raise AssertionError(f"result[{idx}] flowscope.llmTriage missing '{key}'")


def evaluate_semantic_auth(
    flowscope_bin: str,
    repo_root: str,
    provider: str,
    model: str | None,
    cache_dir: Path,
) -> dict[str, Any]:
    gold_entries, files = load_python_auth_benchmark(repo_root)
    staging_dir = Path(tempfile.mkdtemp(prefix="flowscope-llm-auth-"))
    try:
        uri_map = stage_neutral_eval_files(files, staging_dir)
        raw_sarif = run_llm_detect(
            flowscope_bin, staging_dir, provider, model, cache_dir
        )
        replay_sarif = run_llm_detect(
            flowscope_bin, staging_dir, provider, model, cache_dir
        )
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    remapped = remap_sarif_uris(raw_sarif, uri_map)
    metrics = real_cve.score_flow_aware(
        flowscope_bin, gold_entries, remapped, real_cve.GOLD_MATCH_LINE_TOLERANCE
    )

    negative_uris = {f["uri"] for f in files if f["is_negative"]}
    results = remapped["runs"][0]["results"]
    replay_results = replay_sarif["runs"][0]["results"]
    replay_all_cached = all(
        r.get("properties", {}).get("flowscope.llmSemantic", {}).get("fromCache")
        is True
        for r in replay_results
    )

    per_cwe: dict[str, dict[str, Any]] = {}
    for cwe in AUTH_FAMILY_CWES:
        cwe_gold = [g for g in gold_entries if g["cwe_id"] == cwe]
        cwe_res = [r for r in results if r["ruleId"] == cwe]
        cwe_sarif = {"version": "2.1.0", "runs": [{"results": cwe_res}]}
        cwe_m = real_cve.score_flow_aware(
            flowscope_bin, cwe_gold, cwe_sarif, real_cve.GOLD_MATCH_LINE_TOLERANCE
        )
        per_cwe[cwe] = {
            "gold": len(cwe_gold),
            "tp": cwe_m["true_positives"],
            "fp": cwe_m["false_positives"],
            "fn": cwe_m["false_negatives"],
            "detection_rate": _round4(
                cwe_m["true_positives"] / len(cwe_gold) if cwe_gold else 0.0
            ),
        }

    negative_alerts = [
        r
        for r in results
        if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        in negative_uris
    ]
    tn = len(negative_uris) - len(
        {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in negative_alerts
        }
    )
    tp = int(metrics["true_positives"])
    fp = int(metrics["false_positives"])
    fn = int(metrics["false_negatives"])

    return {
        "requirement": "LLM-04",
        "provider": provider,
        "model": model or "default",
        "anti_leakage_applied": True,
        "gold_total": len(gold_entries),
        "negative_files": len(negative_uris),
        "total_files": len(files),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn_files": tn,
        "detection_rate": _round4(tp / len(gold_entries) if gold_entries else 0.0),
        "precision": _round4(metrics["precision"]),
        "recall": _round4(metrics["recall"]),
        "f1": _round4(metrics["f1_score"]),
        "mcc_file_negatives": _compute_mcc(tp, fp, fn, tn),
        "negative_file_alerts": len(negative_alerts),
        "replay_all_from_cache": replay_all_cached,
        "per_cwe": per_cwe,
    }


def evaluate_real_cve_triage(
    flowscope_bin: str,
    repo_root: str,
    provider: str,
    model: str | None,
    cache_dir: Path,
) -> dict[str, Any]:
    manifest = real_cve.load_manifest()
    fixtures_root = Path(repo_root) / "eval" / "data" / "real_cve" / "fixtures"

    per_language: dict[str, Any] = {}
    findings_log: list[dict[str, Any]] = []
    base_totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    triaged_totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    replay_all_cached = True

    for lang in real_cve.LANGUAGES:
        entries = real_cve.entries_for_language(manifest, lang)
        if not entries:
            continue
        gold = real_cve.gold_for_language(manifest, lang)
        raw_sarif = real_cve.run_scan_sarif(flowscope_bin, repo_root, lang)
        lang_dir = fixtures_root / lang
        triaged_sarif = run_llm_triage(
            flowscope_bin, raw_sarif, lang_dir, provider, model, cache_dir
        )
        replay_sarif = run_llm_triage(
            flowscope_bin, raw_sarif, lang_dir, provider, model, cache_dir
        )
        verify_annotate_only_invariant(raw_sarif, triaged_sarif)
        for res in replay_sarif["runs"][0]["results"]:
            if (
                res.get("properties", {})
                .get("flowscope.llmTriage", {})
                .get("fromCache")
                is not True
            ):
                replay_all_cached = False

        base_m = real_cve.score_flow_aware(
            flowscope_bin, gold, raw_sarif, real_cve.GOLD_MATCH_LINE_TOLERANCE
        )
        filtered = filter_sarif_by_triage_verdict(triaged_sarif)
        tri_m = real_cve.score_flow_aware(
            flowscope_bin, gold, filtered, real_cve.GOLD_MATCH_LINE_TOLERANCE
        )

        for key, m_key in (
            ("tp", "true_positives"),
            ("fp", "false_positives"),
            ("fn", "false_negatives"),
            ("tn", "true_negatives"),
        ):
            base_totals[key] += int(base_m[m_key])
            triaged_totals[key] += int(tri_m[m_key])

        for res in triaged_sarif["runs"][0]["results"]:
            loc = res["locations"][0]["physicalLocation"]
            meta = res["properties"]["flowscope.llmTriage"]
            findings_log.append(
                {
                    "language": lang,
                    "ruleId": res["ruleId"],
                    "uri": loc["artifactLocation"]["uri"],
                    "startLine": loc["region"]["startLine"],
                    "verdict": meta["verdict"],
                    "model": meta["model"],
                    "cacheKey": meta["cacheKey"],
                    "rationale": meta.get("rationale", ""),
                }
            )

        per_language[lang] = {
            "baseline": {
                "tp": base_m["true_positives"],
                "fp": base_m["false_positives"],
                "fn": base_m["false_negatives"],
                "tn": base_m["true_negatives"],
                "precision": _round4(base_m["precision"]),
                "recall": _round4(base_m["recall"]),
                "mcc": _round4(base_m["mcc"]),
            },
            "triaged_view": {
                "tp": tri_m["true_positives"],
                "fp": tri_m["false_positives"],
                "fn": tri_m["false_negatives"],
                "tn": tri_m["true_negatives"],
                "precision": _round4(tri_m["precision"]),
                "recall": _round4(tri_m["recall"]),
                "mcc": _round4(tri_m["mcc"]),
            },
        }

    def summarize(totals: dict[str, int]) -> dict[str, Any]:
        tp, fp, fn, tn = totals["tp"], totals["fp"], totals["fn"], totals["tn"]
        p = tp / (tp + fp) if (tp + fp) else 0.0
        r = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": _round4(p),
            "recall": _round4(r),
            "f1": _round4(f1),
            "mcc": _compute_mcc(tp, fp, fn, tn),
        }

    base_pooled = summarize(base_totals)
    tri_pooled = summarize(triaged_totals)

    return {
        "requirement": "LLM-05",
        "provider": provider,
        "model": model or "default",
        "annotate_only_verified": True,
        "replay_all_from_cache": replay_all_cached,
        "sample_size_too_small_for_headline": True,
        "pooled_baseline": base_pooled,
        "pooled_triaged_view": tri_pooled,
        "deltas": {
            "precision_gain": _round4(
                tri_pooled["precision"] - base_pooled["precision"]
            ),
            "recall_loss": _round4(base_pooled["recall"] - tri_pooled["recall"]),
            "f1_delta": _round4(tri_pooled["f1"] - base_pooled["f1"]),
            "mcc_delta": _round4(tri_pooled["mcc"] - base_pooled["mcc"]),
        },
        "languages": per_language,
        "verdicts": findings_log,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Phase 12 LLM semantic auth detectors (LLM-04) and FP triage (LLM-05)"
    )
    parser.add_argument("--flowscope-bin", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--provider", default="ollama")
    parser.add_argument("--model", default="qwen2.5-coder:7b")
    parser.add_argument("--cache-dir", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "schema_version": 1,
        "semantic_auth": evaluate_semantic_auth(
            args.flowscope_bin, args.repo_root, args.provider, args.model, cache_dir
        ),
        "real_cve_triage": evaluate_real_cve_triage(
            args.flowscope_bin, args.repo_root, args.provider, args.model, cache_dir
        ),
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

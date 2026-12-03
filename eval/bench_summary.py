"""Deterministic synth-corpus benchmark summary & independent per-CWE scorer (BASE-01, BASE-03)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Any, Callable

import metrics as metrics_module
from model import SampleOutcome

DEFAULT_LANGUAGES: list[str] = ["python", "javascript", "typescript", "go"]

TAINT_CWES: tuple[str, ...] = (
    "CWE-020",
    "CWE-022",
    "CWE-078",
    "CWE-079",
    "CWE-089",
    "CWE-094",
    "CWE-434",
    "CWE-502",
    "CWE-918",
)

GOLD_MATCH_LINE_TOLERANCE = 3


class ScorerDivergence(RuntimeError):
    """Raised when the independent Python scorer disagrees with Rust compare --verify-recall."""


def read_synth_pin(repo_root: str) -> str:
    pin_path = os.path.join(repo_root, "tests", "fixtures", "SYNTH_COMMIT")
    with open(pin_path, "r", encoding="utf-8") as f:
        pin = f.read().strip()
    if not pin:
        raise RuntimeError(f"empty synth commit pin in {pin_path}")
    return pin


def require_synth(repo_root: str, corpus_dir: str | None = None) -> str:
    """Return `<corpus_root>` (containing `<lang>/gold.sarif.json`) or raise a clear error."""
    pin = read_synth_pin(repo_root)
    if corpus_dir:
        corpus_root = corpus_dir
    else:
        corpus_root = os.path.join(repo_root, "tests", "fixtures", "synth", "corpus")

    if not os.path.isdir(corpus_root):
        raise RuntimeError(
            "synth corpus not found, clone bsommers/synth at the commit in "
            "tests/fixtures/SYNTH_COMMIT into tests/fixtures/synth; the repo is private"
        )

    synth_root = os.path.dirname(os.path.abspath(corpus_root))
    if os.path.isdir(os.path.join(synth_root, ".git")):
        proc = subprocess.run(
            ["git", "-C", synth_root, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            head = proc.stdout.strip()
            if head != pin:
                raise RuntimeError(
                    f"synth checkout at {synth_root} is at {head}, expected pinned commit {pin}"
                )
    return corpus_root


def _flowscope_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for a flowscope child.

    setup-python exports `LD_LIBRARY_PATH` at its own lib directory. Python needs
    that to start. The flowscope binary does not: inheriting it makes the dynamic
    loader miss the system interpreter. Strip it only for the child.
    """
    env = os.environ.copy()
    if extra:
        env.update(extra)
    env.pop("LD_LIBRARY_PATH", None)
    return env


def _flowscope_version(flowscope_bin: str, repo_root: str) -> str:
    proc = subprocess.run(
        [flowscope_bin, "--version"],
        cwd=repo_root,
        env=_flowscope_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"flowscope --version failed: {proc.stderr.strip()}")
    raw = proc.stdout.strip()
    m = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", raw)
    return m.group(1) if m else raw


def run_compare(
    flowscope_bin: str,
    language: str,
    repo_root: str,
    corpus_dir: str | None = None,
) -> dict[str, Any]:
    """Run `flowscope compare --verify-recall --language <lang> --format json --output <tmp>`."""
    extra: dict[str, str] = {}
    if corpus_dir:
        extra["FLOWSCOPE_BENCHMARK_CORPUS_DIR"] = corpus_dir
    env = _flowscope_subprocess_env(extra)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_path = tf.name
    try:
        proc = subprocess.run(
            [
                flowscope_bin,
                "compare",
                "--verify-recall",
                "--source-mode",
                "all-params",
                "--language",
                language,
                "--format",
                "json",
                "--output",
                out_path,
            ],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(
                f"flowscope compare --verify-recall ({language}) exited {proc.returncode}: {proc.stderr.strip()}"
            )
        with open(out_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "metrics" not in data:
            raise RuntimeError(f"unexpected compare JSON shape for {language}")
        return data["metrics"]
    finally:
        if os.path.exists(out_path):
            os.unlink(out_path)


def extract_locations(sarif: dict[str, Any]) -> list[tuple[str, int, str]]:
    """Extract sorted `(uri, start_line, rule_id)` triples matching `compare.rs`."""
    out: list[tuple[str, int, str]] = []
    runs = sarif.get("runs")
    if not isinstance(runs, list):
        return out
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            rule_id = result.get("ruleId")
            if not isinstance(rule_id, str):
                rule_id = "UNKNOWN"
            locations = result.get("locations")
            if not isinstance(locations, list):
                continue
            for loc in locations:
                if not isinstance(loc, dict):
                    continue
                phys = loc.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri") or ""
                if not isinstance(uri, str) or not uri:
                    continue
                start_line = (phys.get("region") or {}).get("startLine")
                if not isinstance(start_line, int) or isinstance(start_line, bool):
                    start_line = 0
                out.append((uri, start_line, rule_id))
    out.sort()
    return out


def score_by_cwe(
    gold_sarif: dict[str, Any],
    scanner_sarif: dict[str, Any],
    tolerance: int = GOLD_MATCH_LINE_TOLERANCE,
) -> dict[str, Any]:
    """Replay `compare.rs` greedy matching and return per-CWE gold/tp + overall tp/fp/fn."""
    gold = extract_locations(gold_sarif)
    scanner = extract_locations(scanner_sarif)
    matched = [False] * len(gold)

    by_cwe: dict[str, dict[str, int]] = {}
    for _uri, _line, rule_id in gold:
        bucket = by_cwe.setdefault(rule_id, {"gold": 0, "tp": 0})
        bucket["gold"] += 1

    tp = 0
    fp = 0
    for s_uri, s_line, s_rule in scanner:
        found_idx: int | None = None
        for idx, (g_uri, g_line, g_rule) in enumerate(gold):
            if matched[idx]:
                continue
            if s_rule == g_rule and s_uri == g_uri and abs(s_line - g_line) <= tolerance:
                found_idx = idx
                break
        if found_idx is not None:
            matched[found_idx] = True
            tp += 1
            by_cwe[s_rule]["tp"] += 1
        else:
            fp += 1

    fn = sum(1 for m in matched if not m)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "by_cwe": dict(sorted(by_cwe.items())),
    }


def _rules_dir_for_language(repo_root: str, language: str) -> str:
    mapped = "javascript" if language in ("typescript", "tsx") else language
    candidate = os.path.join(repo_root, "rules", mapped)
    if os.path.isdir(candidate):
        return candidate
    return os.path.join(repo_root, "rules", "python")


def run_scan_sarif(
    flowscope_bin: str,
    repo_root: str,
    synth_root: str,
    language: str,
) -> dict[str, Any]:
    """Run `flowscope scan corpus/<language>` with `cwd=synth_root` and `FLOWSCOPE_RULES_DIR`."""
    env = _flowscope_subprocess_env(
        {"FLOWSCOPE_RULES_DIR": _rules_dir_for_language(repo_root, language)}
    )
    proc = subprocess.run(
        [flowscope_bin, "scan", "--source-mode", "all-params", f"corpus/{language}"],
        cwd=synth_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"flowscope scan corpus/{language} failed (exit={proc.returncode}): {proc.stderr.strip()}"
        )
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"flowscope scan corpus/{language} returned non-object JSON")
    return data


def _round4(val: float) -> float:
    return round(float(val), 4)


def build_summary(
    flowscope_bin: str,
    repo_root: str,
    languages: list[str] | None = None,
    corpus_dir: str | None = None,
    compare_fn: Callable[[str, str, str, str | None], dict[str, Any]] | None = None,
    scan_fn: Callable[[str, str, str, str], dict[str, Any]] | None = None,
    gold_fn: Callable[[str], dict[str, Any]] | None = None,
    version_fn: Callable[[str, str], str] | None = None,
) -> dict[str, Any]:
    """Build deterministic synth-corpus summary with independent per-CWE cross-check."""
    langs = list(languages) if languages else list(DEFAULT_LANGUAGES)
    pin = read_synth_pin(repo_root)

    corpus_root: str | None = None
    synth_root = ""
    if compare_fn is None or scan_fn is None or gold_fn is None:
        corpus_root = require_synth(repo_root, corpus_dir=corpus_dir)
        synth_root = os.path.dirname(os.path.abspath(corpus_root))

    cmp_runner = compare_fn or run_compare
    scn_runner = scan_fn or run_scan_sarif
    ver_runner = version_fn or _flowscope_version

    def _default_gold(lang: str) -> dict[str, Any]:
        assert corpus_root is not None
        gpath = os.path.join(corpus_root, lang, "gold.sarif.json")
        with open(gpath, "r", encoding="utf-8") as f:
            return json.load(f)

    gold_loader = gold_fn or _default_gold

    lang_entries: dict[str, dict[str, Any]] = {}
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_tn = 0

    for lang in langs:
        m = cmp_runner(flowscope_bin, lang, repo_root, corpus_dir)
        gold_sarif = gold_loader(lang)
        scanner_sarif = scn_runner(flowscope_bin, repo_root, synth_root, lang)
        cwe_res = score_by_cwe(gold_sarif, scanner_sarif, tolerance=GOLD_MATCH_LINE_TOLERANCE)

        rust_triple = (int(m["true_positives"]), int(m["false_positives"]), int(m["false_negatives"]))
        py_triple = (cwe_res["tp"], cwe_res["fp"], cwe_res["fn"])
        if rust_triple != py_triple:
            raise ScorerDivergence(
                f"scorer divergence for {lang}: rust={rust_triple} vs python={py_triple} "
                "(see TRUTH-04, Phase 7)"
            )

        by_cwe = cwe_res["by_cwe"]
        taint_tp = sum(by_cwe[c]["tp"] for c in TAINT_CWES if c in by_cwe)
        taint_total = sum(by_cwe[c]["gold"] for c in TAINT_CWES if c in by_cwe)

        tp = int(m["true_positives"])
        fp = int(m["false_positives"])
        fn = int(m["false_negatives"])
        tn = int(m["true_negatives"])
        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_tn += tn

        lang_entries[lang] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": _round4(m["precision"]),
            "recall": _round4(m["recall"]),
            "f1": _round4(m["f1_score"]),
            "mcc": _round4(m["mcc"]),
            "ground_truth_total": int(m["ground_truth_total"]),
            "scanner_alerts_total": int(m["scanner_alerts_total"]),
            "taint_cwe_recall": {"tp": taint_tp, "total": taint_total},
            "by_cwe": by_cwe,
        }

    pooled_metrics = metrics_module.compute_cwe_metrics(
        {
            SampleOutcome.TRUE_POSITIVE.value: total_tp,
            SampleOutcome.FALSE_POSITIVE.value: total_fp,
            SampleOutcome.FALSE_NEGATIVE.value: total_fn,
            SampleOutcome.TRUE_NEGATIVE.value: total_tn,
        }
    )

    return {
        "schema_version": 1,
        "flowscope_version": ver_runner(flowscope_bin, repo_root),
        "corpus": {"name": "synth", "commit": pin},
        "languages": dict(sorted(lang_entries.items())),
        "pooled": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": _round4(pooled_metrics.precision),
            "recall": _round4(pooled_metrics.recall),
            "f1": _round4(pooled_metrics.f1),
            "mcc": _round4(pooled_metrics.mcc),
        },
    }

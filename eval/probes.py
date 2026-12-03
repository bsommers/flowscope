"""Frontend taint-fidelity probe scorer and ratchet gate (FRONT-01, BASE-03).

Standard library only (ADR 0004). Mirrors `tests/contract/probe_gate.rs` so
the Rust CI gate and `flowscope-eval probes` share the exact D-05 detection
rule and D-06 ratchet semantics.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import PurePosixPath
from typing import Any

EXPECTED_RULE = "CWE-078"

LANG_EXTENSIONS: dict[str, str] = {
    "python": ".py",
    "javascript": ".js",
    "go": ".go",
}


def probe_detected(sarif: dict[str, Any], file_name: str) -> bool:
    """D-05 detection rule: CWE-078 in `file_name` with >= 2 codeFlow steps."""
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        return False
    results = runs[0].get("results")
    if not isinstance(results, list):
        return False

    for result in results:
        if not isinstance(result, dict):
            continue
        if result.get("ruleId") != EXPECTED_RULE:
            continue

        locations = result.get("locations")
        if not isinstance(locations, list) or not locations:
            continue
        uri = (
            locations[0]
            .get("physicalLocation", {})
            .get("artifactLocation", {})
            .get("uri")
        )
        if not isinstance(uri, str) or PurePosixPath(uri.replace("\\", "/")).name != file_name:
            continue

        code_flows = result.get("codeFlows")
        if not isinstance(code_flows, list) or not code_flows:
            continue
        thread_flows = code_flows[0].get("threadFlows")
        if not isinstance(thread_flows, list) or not thread_flows:
            continue
        tf_locs = thread_flows[0].get("locations")
        if isinstance(tf_locs, list) and len(tf_locs) >= 2:
            return True

    return False


def scan_probe(flowscope_bin: str, probe_path: str, repo_root: str | None = None) -> dict[str, Any]:
    """Run `[flowscope_bin, "scan", probe_path]` and return parsed SARIF JSON.

    A non-zero exit code with valid JSON stdout is NOT treated as an error.
    Raises ValueError with the stderr tail if stdout cannot be parsed as JSON.
    """
    proc = subprocess.run(
        [flowscope_bin, "scan", "--source-mode", "all-params", probe_path],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        stderr_tail = "\n".join(proc.stderr.splitlines()[-10:])
        raise ValueError(
            f"flowscope scan {probe_path!r} did not emit valid JSON (exit={proc.exit_code if hasattr(proc, 'exit_code') else proc.returncode}): {exc}\n{stderr_tail}"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(f"flowscope scan {probe_path!r} returned non-object JSON")
    return data


def _list_probe_files(lang_dir: str, ext: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for name in sorted(os.listdir(lang_dir)):
        full = os.path.join(lang_dir, name)
        if os.path.isfile(full) and name.endswith(ext):
            entries.append((name, full))
    return entries


def score(
    flowscope_bin: str,
    probes_dir: str,
    languages: list[str] | None = None,
    repo_root: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Scan all probes under `probes_dir` (one file per call) and return per-language scores."""
    if not os.path.isdir(probes_dir):
        raise FileNotFoundError(f"probes directory not found: {probes_dir}")

    disk_langs = sorted(
        name
        for name in os.listdir(probes_dir)
        if os.path.isdir(os.path.join(probes_dir, name))
    )
    target_langs = sorted(languages) if languages else disk_langs

    out: dict[str, dict[str, Any]] = {}
    for lang in target_langs:
        ext = LANG_EXTENSIONS.get(lang)
        if ext is None:
            raise ValueError(f"unsupported probe language: {lang}")
        lang_dir = os.path.join(probes_dir, lang)
        if not os.path.isdir(lang_dir):
            raise FileNotFoundError(f"probe language directory not found: {lang_dir}")

        probes_map: dict[str, bool] = {}
        for name, full_path in _list_probe_files(lang_dir, ext):
            sarif = scan_probe(flowscope_bin, os.path.abspath(full_path), repo_root=repo_root)
            probes_map[name] = probe_detected(sarif, name)

        out[lang] = {
            "total": len(probes_map),
            "detected": sum(1 for v in probes_map.values() if v),
            "probes": probes_map,
        }
    return out


def load_baseline(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "languages" not in data:
        raise ValueError(f"invalid baseline shape in {path!r}")
    return data


def compare(current: dict[str, dict[str, Any]], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare `current` scan results against `baseline`."""
    bl_langs: dict[str, Any] = baseline.get("languages", {})
    cur_keys = set(current.keys())
    bl_keys = set(bl_langs.keys())

    shape_errors: list[str] = []
    regressions: list[dict[str, Any]] = []
    stale: list[str] = []

    for lang in sorted(cur_keys - bl_keys):
        shape_errors.append(f"language {lang!r} has no baseline entry")
    for lang in sorted(bl_keys - cur_keys):
        shape_errors.append(f"baseline language {lang!r} has no directory on disk")

    for lang in sorted(cur_keys & bl_keys):
        cur_entry = current[lang]
        bl_entry = bl_langs[lang]
        cur_probes = cur_entry.get("probes", {})
        bl_probes = bl_entry.get("probes", {})

        if set(cur_probes.keys()) != set(bl_probes.keys()):
            extra = sorted(set(cur_probes.keys()) - set(bl_probes.keys()))
            missing = sorted(set(bl_probes.keys()) - set(cur_probes.keys()))
            shape_errors.append(
                f"{lang}: probe set differs from baseline (extra={extra}, missing={missing})"
            )
            continue

        if cur_entry["total"] != bl_entry.get("total"):
            shape_errors.append(
                f"{lang}: total {cur_entry['total']} != baseline total {bl_entry.get('total')}"
            )

        cur_det = cur_entry["detected"]
        bl_det = bl_entry["detected"]
        if cur_det < bl_det:
            flipped = sorted(
                name
                for name, was in bl_probes.items()
                if was and not cur_probes.get(name, False)
            )
            regressions.append(
                {
                    "language": lang,
                    "detected": cur_det,
                    "total": cur_entry["total"],
                    "baseline": bl_det,
                    "flipped": flipped,
                }
            )
        elif cur_det > bl_det:
            stale.append(lang)

    return {
        "regressions": regressions,
        "stale": stale,
        "shape_errors": shape_errors,
    }


def build_baseline(
    current: dict[str, dict[str, Any]], existing: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build a baseline dict preserving untouched languages from `existing`."""
    merged_langs: dict[str, Any] = {}
    if existing and isinstance(existing.get("languages"), dict):
        for lang, entry in existing["languages"].items():
            merged_langs[lang] = entry
    for lang, entry in current.items():
        merged_langs[lang] = {
            "total": entry["total"],
            "detected": entry["detected"],
            "probes": dict(sorted(entry["probes"].items())),
        }

    return {
        "version": 1,
        "expected_rule": EXPECTED_RULE,
        "languages": dict(sorted(merged_langs.items())),
    }


def render_markdown(
    current: dict[str, dict[str, Any]], baseline: dict[str, Any] | None = None
) -> str:
    """Render a compact Markdown summary table of probe detections."""
    bl_langs = baseline.get("languages", {}) if baseline else {}
    lines = [
        "| Language | Detected | Total | Baseline |",
        "| --- | ---: | ---: | ---: |",
    ]
    for lang in sorted(current.keys()):
        entry = current[lang]
        bl_det = bl_langs.get(lang, {}).get("detected", "-")
        lines.append(f"| {lang} | {entry['detected']} | {entry['total']} | {bl_det} |")
    return "\n".join(lines) + "\n"

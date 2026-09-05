"""Serializes an Evaluation Report (contracts/evaluation-report-schema.md)."""

from __future__ import annotations

import json
import os
import re

from model import EvaluationReport

_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9_.-]+")


def _sanitize(component: str) -> str:
    return _UNSAFE_CHARS.sub("-", component)


def default_report_path(results_dir: str, dataset_version: str, flowscope_build: str, timestamp: str) -> str:
    """`<dataset-version>__<flowscope-build>__<timestamp>.json` (research.md #9,
    eval/results/README.md)."""
    name = f"{_sanitize(dataset_version)}__{_sanitize(flowscope_build)}__{_sanitize(timestamp)}.json"
    return os.path.join(results_dir, name)


def write_report(report: EvaluationReport, path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, indent=2, sort_keys=True)
        f.write("\n")


def read_report(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_latest_report(results_dir: str, dataset_version: str) -> str | None:
    """The most recently written committed report matching `dataset_version` under
    `results_dir` (research.md #8's default `--baseline`), or None when there isn't one yet."""
    if not os.path.isdir(results_dir):
        return None
    prefix = _sanitize(dataset_version) + "__"
    candidates = [
        os.path.join(results_dir, name)
        for name in os.listdir(results_dir)
        if name.startswith(prefix) and name.endswith(".json")
    ]
    if not candidates:
        return None
    return max(candidates, key=os.path.getmtime)

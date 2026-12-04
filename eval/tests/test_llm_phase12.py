"""Unit tests for Phase 12 evaluation helpers (`eval/llm_phase12.py`)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_EVAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)

import llm_phase12  # noqa: E402


def test_sanitize_source_preserves_line_numbers_and_strips_gold_labels() -> None:
    src = (
        "def delete_account(user, target):\n"
        "    # GOLD: CWE-862\n"
        "    _delete(target)\n"
    )
    cleaned = llm_phase12.sanitize_source_for_eval(src)
    assert "GOLD" not in cleaned
    assert "CWE-862" not in cleaned
    assert len(cleaned.splitlines()) == len(src.splitlines())
    assert cleaned.splitlines()[2] == "    _delete(target)"


def test_remap_sarif_uris_restores_corpus_paths() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CWE-862",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/tmp/s/case_01.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "/tmp/s/case_01.py"
                                                        },
                                                        "region": {"startLine": 3},
                                                    }
                                                }
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ],
    }
    remapped = llm_phase12.remap_sarif_uris(
        sarif, {"case_01.py": "corpus/python/cwe-862-missing-authorization/vuln_variant_1.py"}
    )
    res = remapped["runs"][0]["results"][0]
    assert (
        res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "corpus/python/cwe-862-missing-authorization/vuln_variant_1.py"
    )
    assert (
        res["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"][
            "physicalLocation"
        ]["artifactLocation"]["uri"]
        == "corpus/python/cwe-862-missing-authorization/vuln_variant_1.py"
    )


def test_verify_annotate_only_invariant_and_filter_view() -> None:
    raw = {
        "runs": [
            {
                "results": [
                    {"ruleId": "CWE-078"},
                    {"ruleId": "CWE-022"},
                ]
            }
        ]
    }
    triaged = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CWE-078",
                        "properties": {
                            "flowscope.llmTriage": {
                                "verdict": "false_positive",
                                "model": "m",
                                "cacheKey": "k1",
                                "promptVersion": "triage-v1",
                                "fromCache": False,
                            }
                        },
                    },
                    {
                        "ruleId": "CWE-022",
                        "properties": {
                            "flowscope.llmTriage": {
                                "verdict": "true_positive",
                                "model": "m",
                                "cacheKey": "k2",
                                "promptVersion": "triage-v1",
                                "fromCache": False,
                            }
                        },
                    },
                ]
            }
        ]
    }
    llm_phase12.verify_annotate_only_invariant(raw, triaged)
    filtered = llm_phase12.filter_sarif_by_triage_verdict(triaged)
    assert len(triaged["runs"][0]["results"]) == 2
    assert [r["ruleId"] for r in filtered["runs"][0]["results"]] == ["CWE-022"]

    dropped = {"runs": [{"results": [triaged["runs"][0]["results"][1]]}]}
    with pytest.raises(AssertionError):
        llm_phase12.verify_annotate_only_invariant(raw, dropped)


def test_load_python_auth_benchmark_counts_14_gold_findings() -> None:
    repo_root = str(Path(_EVAL_DIR).parent)
    gold_path = (
        Path(repo_root)
        / "tests"
        / "fixtures"
        / "synth"
        / "corpus"
        / "python"
        / "gold.sarif.json"
    )
    if not gold_path.exists():
        pytest.skip("synth checkout not present")
    gold, files = llm_phase12.load_python_auth_benchmark(repo_root)
    assert len(gold) == 14
    assert len(files) >= 14

#!/usr/bin/env python3
"""CLI entrypoint for the evaluation harness (contracts/harness-cli-interface.md).

Usage: python3 eval/harness.py run --flowscope-bin <path> --dataset <path>
       --dataset-format cvefixes --dataset-version <label> [--out <report.json>]
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

import os

import classify
import coverage
import flowscope_runner
import materialize
import metrics
import report as report_module
import scaling as scaling_module
from ingest import cvefixes
from model import EvaluationReport, HeldOutDataset, SampleOutcome

_EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
_FLOWSCOPE_REPO_ROOT = os.path.dirname(_EVAL_DIR)
_RESULTS_DIR = os.path.join(_EVAL_DIR, "results")

_INGESTERS = {
    "cvefixes": cvefixes.ingest,
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="flowscope-eval")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--flowscope-bin", required=True)
    run_parser.add_argument("--dataset", required=True)
    run_parser.add_argument("--dataset-format", required=True, choices=sorted(_INGESTERS.keys()) or ["cvefixes"])
    run_parser.add_argument("--dataset-version", required=True)
    run_parser.add_argument("--baseline", default=None)
    run_parser.add_argument("--scaling-tolerance", type=float, default=20.0)
    run_parser.add_argument("--out", default=None)

    return parser


def _run(args: argparse.Namespace) -> int:
    covered = coverage.covered_cwes(_FLOWSCOPE_REPO_ROOT)

    ingest_fn = _INGESTERS.get(args.dataset_format)
    if ingest_fn is None:
        print(f"error: unsupported --dataset-format {args.dataset_format!r}", file=sys.stderr)
        return 1

    try:
        pairs = ingest_fn(args.dataset, covered)
    except (OSError, ValueError) as e:
        print(f"error: could not ingest dataset {args.dataset!r}: {e}", file=sys.stderr)
        return 1

    started_at = datetime.now(timezone.utc).isoformat()

    try:
        flowscope_build = flowscope_runner.flowscope_version(args.flowscope_bin)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"error: could not execute flowscope binary {args.flowscope_bin!r}: {e}", file=sys.stderr)
        return 1

    baseline_path = args.baseline or report_module.find_latest_report(
        _RESULTS_DIR, args.dataset_version
    )
    baseline_data = report_module.read_report(baseline_path) if baseline_path else None

    outcomes: list[tuple[str, SampleOutcome]] = []
    with tempfile.TemporaryDirectory(prefix="flowscope-eval-") as scratch_dir:
        for vulnerable, safe in pairs:
            cwe = vulnerable.label.cwe

            vuln_dir = materialize.materialize(vulnerable, scratch_dir)
            vuln_scan = flowscope_runner.scan(args.flowscope_bin, vuln_dir)
            outcomes.append((cwe, classify.classify(vulnerable, vuln_scan, covered)))

            safe_dir = materialize.materialize(safe, scratch_dir)
            safe_scan = flowscope_runner.scan(args.flowscope_bin, safe_dir)
            outcomes.append(
                (cwe, classify.classify(safe, safe_scan, covered, safe_target_cwe=cwe))
            )

        finished_at = datetime.now(timezone.utc).isoformat()

        all_samples = [s for pair in pairs for s in pair]
        scaling_measurements = scaling_module.measure_scaling(
            args.flowscope_bin, all_samples, scratch_dir, args.scaling_tolerance, baseline_data
        )

    baseline_used = baseline_path

    computed_metrics = metrics.compute_metrics(outcomes, covered)
    sample_outcome_counts = dict(computed_metrics.overall.sample_outcome_counts)

    dataset = HeldOutDataset(path=args.dataset, format=args.dataset_format, version=args.dataset_version)
    evaluation_report = EvaluationReport(
        flowscope_build=flowscope_build,
        dataset=dataset,
        started_at=started_at,
        finished_at=finished_at,
        sample_outcome_counts=sample_outcome_counts,
        metrics=computed_metrics,
        scaling=scaling_measurements,
        baseline_report=baseline_used,
    )

    out_path = args.out or report_module.default_report_path(
        _RESULTS_DIR, args.dataset_version, flowscope_build, finished_at.replace(":", "-")
    )
    report_module.write_report(evaluation_report, out_path)

    overall = computed_metrics.overall
    print(
        f"overall: precision={overall.precision:.3f} recall={overall.recall:.3f} "
        f"f1={overall.f1:.3f} safe_code_false_positive_rate={overall.safe_code_false_positive_rate:.3f}"
    )
    if any(s.regression for s in scaling_measurements):
        print("scaling: REGRESSION FLAGGED (see report for details)")
    print(f"report written to {out_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _run(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""CLI entrypoint for the evaluation harness (contracts/harness-cli-interface.md).

Usage: python3 eval/harness.py run --flowscope-bin <path> --dataset <path>
       --dataset-format cvefixes --dataset-version <label> [--out <report.json>]
       python3 eval/harness.py power --report <report.json> [--format markdown|json]
       python3 eval/harness.py stability --csv <measurements.csv> [--cv-threshold 5.0]
"""

from __future__ import annotations

import argparse
import json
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
import power as power_module
import report as report_module
import scaling as scaling_module
from ingest import cvefixes, diversevul, primevul
from model import EvaluationReport, ExtractedSample, HeldOutDataset, SampleOutcome

_EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
_FLOWSCOPE_REPO_ROOT = os.path.dirname(_EVAL_DIR)
_RESULTS_DIR = os.path.join(_EVAL_DIR, "results")

_INGESTERS = {
    "cvefixes": cvefixes.ingest,
    "diversevul": diversevul.ingest,
    "primevul": primevul.ingest,
}


def _normalize_samples(
    dataset_format: str, ingested
) -> list[tuple[ExtractedSample, str]]:
    """Normalizes any ingester's native return shape into a flat list of (sample, target_cwe)
    pairs (research.md #12, tasks.md T037) - the shape the rest of `_run`'s classification loop
    operates on regardless of which dataset format produced the samples (FR-006, SC-004)."""
    if dataset_format == "cvefixes":
        # CVEfixes returns (vulnerable, safe) pairs sharing one CWE (research.md #3-4).
        flat: list[tuple[ExtractedSample, str]] = []
        for vulnerable, safe in ingested:
            cwe = vulnerable.label.cwe
            flat.append((vulnerable, cwe))
            flat.append((safe, cwe))
        return flat
    # diversevul / primevul already return flat (sample, target_cwe) pairs (research.md #12).
    return ingested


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

    # Issue #15: statistical power / Wilson CI / MDE matrix over a `run` evaluation report.
    power_parser = subparsers.add_parser("power")
    power_parser.add_argument("--report", required=True, help="evaluation report JSON from `run`")
    power_parser.add_argument("--confidence", type=float, default=0.95)
    power_parser.add_argument("--power", type=float, default=0.80)
    power_parser.add_argument("--margin", type=float, default=0.15, help="target CI half-width")
    power_parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    power_parser.add_argument("--out", default=None)
    power_parser.add_argument("--fail-on-underpowered", action="store_true")

    # Issue #15: coefficient-of-variation stability over repeated-measurement CSVs.
    stability_parser = subparsers.add_parser("stability")
    stability_parser.add_argument("--csv", required=True)
    stability_parser.add_argument("--cv-threshold", type=float, default=5.0, help="max CV %%")
    stability_parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    stability_parser.add_argument("--out", default=None)
    stability_parser.add_argument("--fail-on-unstable", action="store_true")

    return parser


def _emit(text: str, out_path: str | None) -> None:
    if out_path is None:
        sys.stdout.write(text)
        return
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"written to {out_path}", file=sys.stderr)


def _power(args: argparse.Namespace) -> int:
    try:
        analysis = power_module.analyze_report(
            report_module.read_report(args.report), args.confidence, args.power, args.margin
        )
    except (OSError, ValueError) as e:  # json.JSONDecodeError is a ValueError
        print(f"error: could not analyze report {args.report!r}: {e}", file=sys.stderr)
        return 1
    if args.format == "json":
        text = json.dumps(analysis, indent=2, sort_keys=True) + "\n"
    else:
        text = power_module.render_power_markdown(analysis)
    _emit(text, args.out)
    return 1 if args.fail_on_underpowered and analysis["summary"]["underpowered_strata"] else 0


def _stability(args: argparse.Namespace) -> int:
    try:
        analysis = power_module.analyze_stability(args.csv, args.cv_threshold)
    except (OSError, ValueError) as e:
        print(f"error: could not analyze {args.csv!r}: {e}", file=sys.stderr)
        return 1
    if args.format == "json":
        text = json.dumps(analysis, indent=2, sort_keys=True) + "\n"
    else:
        text = power_module.render_stability_markdown(analysis)
    _emit(text, args.out)
    return 1 if args.fail_on_unstable and analysis["summary"]["unstable_columns"] else 0


def _load_ingested_samples(
    dataset_format: str, dataset_path: str, covered: set[str]
) -> list[tuple[ExtractedSample, str]] | None:
    """Ingest and normalize dataset samples."""
    ingest_fn = _INGESTERS.get(dataset_format)
    if ingest_fn is None:
        print(f"error: unsupported --dataset-format {dataset_format!r}", file=sys.stderr)
        return None
    try:
        ingested = ingest_fn(dataset_path, covered)
    except (OSError, ValueError) as e:
        print(f"error: could not ingest dataset {dataset_path!r}: {e}", file=sys.stderr)
        return None
    return _normalize_samples(dataset_format, ingested)


def _evaluate_all_samples(
    flowscope_bin: str,
    normalized_samples: list[tuple[ExtractedSample, str]],
    covered: set[str],
    scratch_dir: str,
) -> list[tuple[str, SampleOutcome]]:
    """Execute scan and classification across all normalized dataset samples."""
    outcomes: list[tuple[str, SampleOutcome]] = []
    for sample, cwe in normalized_samples:
        sample_dir = materialize.materialize(sample, scratch_dir)
        scan_result = flowscope_runner.scan(flowscope_bin, sample_dir)
        if sample.kind == "vulnerable":
            outcome = classify.classify(sample, scan_result, covered)
        else:
            outcome = classify.classify(sample, scan_result, covered, safe_target_cwe=cwe)
        outcomes.append((cwe, outcome))
    return outcomes


def _run(args: argparse.Namespace) -> int:
    covered = coverage.covered_cwes(_FLOWSCOPE_REPO_ROOT)
    normalized_samples = _load_ingested_samples(args.dataset_format, args.dataset, covered)
    if normalized_samples is None:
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

    with tempfile.TemporaryDirectory(prefix="flowscope-eval-") as scratch_dir:
        outcomes = _evaluate_all_samples(args.flowscope_bin, normalized_samples, covered, scratch_dir)
        finished_at = datetime.now(timezone.utc).isoformat()
        all_samples = [sample for sample, _cwe in normalized_samples]
        scaling_measurements = scaling_module.measure_scaling(
            args.flowscope_bin, all_samples, scratch_dir, args.scaling_tolerance, baseline_data
        )

    computed_metrics = metrics.compute_metrics(outcomes, covered)
    dataset = HeldOutDataset(path=args.dataset, format=args.dataset_format, version=args.dataset_version)
    evaluation_report = EvaluationReport(
        flowscope_build=flowscope_build,
        dataset=dataset,
        started_at=started_at,
        finished_at=finished_at,
        sample_outcome_counts=dict(computed_metrics.overall.sample_outcome_counts),
        metrics=computed_metrics,
        scaling=scaling_measurements,
        baseline_report=baseline_path,
    )

    out_path = args.out or report_module.default_report_path(
        _RESULTS_DIR, args.dataset_version, flowscope_build, finished_at.replace(":", "-")
    )
    report_module.write_report(evaluation_report, out_path)

    overall = computed_metrics.overall
    print(
        f"overall: precision={overall.precision:.3f} recall={overall.recall:.3f} "
        f"f1={overall.f1:.3f} mcc={overall.mcc:.3f} "
        f"safe_code_false_positive_rate={overall.safe_code_false_positive_rate:.3f}"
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
    if args.command == "power":
        return _power(args)
    if args.command == "stability":
        return _stability(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""CLI entrypoint for the evaluation harness (contracts/harness-cli-interface.md).

Usage: python3 eval/harness.py run --flowscope-bin <path> --dataset <path>
       --dataset-format cvefixes --dataset-version <label> [--out <report.json>]
       python3 eval/harness.py power --report <report.json> [--format markdown|json]
       python3 eval/harness.py stability --csv <measurements.csv> [--cv-threshold 5.0]
       python3 eval/harness.py probes [--flowscope-bin <path>] [--check | --update-baseline]
       python3 eval/harness.py bench-summary [--flowscope-bin <path>] [--out <summary.json>] [--check]
       python3 eval/harness.py bench-render [--summary <summary.json>] (--write | --check)
       python3 eval/harness.py check-claims [--root <path>] [--format text|json]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

import os

import bench_render as bench_render_module
import bench_summary as bench_summary_module
import claims as claims_module
import classify
import coverage
import flowscope_runner
import materialize
import metrics
import power as power_module
import probes as probes_module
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

    # FRONT-01 / BASE-03: frontend taint-fidelity probe scorer and ratchet gate.
    probes_parser = subparsers.add_parser("probes")
    probes_parser.add_argument("--flowscope-bin", default=None)
    probes_parser.add_argument(
        "--probes-dir",
        default=os.path.join(_FLOWSCOPE_REPO_ROOT, "tests", "fixtures", "probes"),
    )
    probes_parser.add_argument("--baseline", default=None)
    probes_parser.add_argument("--language", action="append", dest="languages", default=None)
    probes_parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    probes_parser.add_argument("--out", default=None)
    probes_mode = probes_parser.add_mutually_exclusive_group()
    probes_mode.add_argument("--check", action="store_true")
    probes_mode.add_argument("--update-baseline", action="store_true")

    # BASE-01 / BASE-03: deterministic synth-corpus summary and marker-block doc renderer.
    bs_parser = subparsers.add_parser("bench-summary")
    bs_parser.add_argument("--flowscope-bin", default=None)
    bs_parser.add_argument("--languages", default=None, help="comma-separated languages")
    bs_parser.add_argument("--corpus-dir", default=None)
    bs_parser.add_argument(
        "--out",
        default=os.path.join(_RESULTS_DIR, "bench-summary.json"),
    )
    bs_parser.add_argument("--check", action="store_true")

    br_parser = subparsers.add_parser("bench-render")
    br_parser.add_argument(
        "--summary",
        default=os.path.join(_RESULTS_DIR, "bench-summary.json"),
    )
    br_parser.add_argument("--root", default=_FLOWSCOPE_REPO_ROOT)
    br_mode = br_parser.add_mutually_exclusive_group(required=True)
    br_mode.add_argument("--write", action="store_true")
    br_mode.add_argument("--check", action="store_true")

    # BASE-02: unqualified claim scanner.
    cc_parser = subparsers.add_parser("check-claims")
    cc_parser.add_argument("--root", default=_FLOWSCOPE_REPO_ROOT)
    cc_parser.add_argument("--format", choices=["text", "json"], default="text")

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


def _resolve_flowscope_bin(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("FLOWSCOPE_BIN")
    if env_bin:
        return env_bin
    return os.path.join(_FLOWSCOPE_REPO_ROOT, "target", "release", "flowscope")


def _probes(args: argparse.Namespace) -> int:
    flowscope_bin = _resolve_flowscope_bin(args.flowscope_bin)
    if not os.path.isfile(flowscope_bin):
        print(f"error: flowscope binary not found: {flowscope_bin!r}", file=sys.stderr)
        return 2
    if not os.path.isdir(args.probes_dir):
        print(f"error: probes directory not found: {args.probes_dir!r}", file=sys.stderr)
        return 2

    baseline_path = args.baseline or os.path.join(args.probes_dir, "baseline.json")
    try:
        current = probes_module.score(
            flowscope_bin,
            args.probes_dir,
            languages=args.languages,
            repo_root=_FLOWSCOPE_REPO_ROOT,
        )
    except (OSError, ValueError) as e:
        print(f"error: probe scan failed: {e}", file=sys.stderr)
        return 1

    if args.update_baseline:
        existing = probes_module.load_baseline(baseline_path) if os.path.isfile(baseline_path) else None
        updated = probes_module.build_baseline(current, existing=existing)
        os.makedirs(os.path.dirname(os.path.abspath(baseline_path)), exist_ok=True)
        with open(baseline_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(updated, indent=2, sort_keys=True) + "\n")
        print(f"baseline written: {baseline_path}")
        return 0

    baseline = probes_module.load_baseline(baseline_path) if os.path.isfile(baseline_path) else None
    if args.format == "json":
        text = json.dumps(current, indent=2, sort_keys=True) + "\n"
    else:
        text = probes_module.render_markdown(current, baseline)
    _emit(text, args.out)

    if args.check:
        if baseline is None:
            print(f"error: baseline not found: {baseline_path!r}", file=sys.stderr)
            return 2
        diff = probes_module.compare(current, baseline)
        if diff["shape_errors"] or diff["regressions"]:
            for err in diff["shape_errors"]:
                print(f"shape error: {err}", file=sys.stderr)
            for reg in diff["regressions"]:
                print(
                    f"regression: {reg['language']} detected {reg['detected']}/{reg['total']} "
                    f"< baseline {reg['baseline']} (flipped: {reg['flipped']})",
                    file=sys.stderr,
                )
            print("probe gate: FAIL")
            return 1
        if diff["stale"]:
            print(f"probe gate: PASS (baseline is stale: {', '.join(diff['stale'])})")
        else:
            print("probe gate: PASS")
    return 0


def _bench_summary(args: argparse.Namespace) -> int:
    flowscope_bin = _resolve_flowscope_bin(args.flowscope_bin)
    if not os.path.isfile(flowscope_bin):
        print(f"error: flowscope binary not found: {flowscope_bin!r}", file=sys.stderr)
        return 2
    langs = (
        [s.strip() for s in args.languages.split(",") if s.strip()]
        if args.languages
        else None
    )
    try:
        summary = bench_summary_module.build_summary(
            flowscope_bin,
            _FLOWSCOPE_REPO_ROOT,
            languages=langs,
            corpus_dir=args.corpus_dir,
        )
    except bench_summary_module.ScorerDivergence as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as e:
        print(f"error: bench-summary failed: {e}", file=sys.stderr)
        return 2

    rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not os.path.isfile(args.out):
            print(f"error: committed summary not found: {args.out!r}", file=sys.stderr)
            return 1
        with open(args.out, "r", encoding="utf-8") as f:
            committed = f.read()
        if committed != rendered:
            print(f"bench-summary: DRIFT detected against {args.out}", file=sys.stderr)
            return 1
        print("bench-summary: PASS")
        return 0

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(rendered)
    print(f"summary written: {args.out}")
    return 0


def _bench_render(args: argparse.Namespace) -> int:
    try:
        with open(args.summary, "r", encoding="utf-8") as f:
            summary = json.load(f)
    except (OSError, ValueError) as e:
        print(f"error: could not load summary {args.summary!r}: {e}", file=sys.stderr)
        return 2

    if args.write:
        try:
            changed = bench_render_module.write_docs(args.root, summary)
        except (OSError, ValueError) as e:
            print(f"error: bench-render failed: {e}", file=sys.stderr)
            return 1
        print(f"bench-render: wrote {len(changed)} file(s): {changed}")
        return 0

    issues = bench_render_module.check_docs(args.root, summary)
    if issues:
        for issue in issues:
            print(f"bench-render: {issue}", file=sys.stderr)
        return 1
    print("bench-render: PASS")
    return 0


def _check_claims(args: argparse.Namespace) -> int:
    violations = claims_module.check_claims(args.root)
    if args.format == "json":
        payload = {
            "violations": [
                {"path": v.path, "line": v.line, "text": v.text}
                for v in violations
            ]
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for v in violations:
            print(f"{v.path}:{v.line}: {v.text}")
        print(f"check-claims: {len(violations)} violations")
    return 1 if violations else 0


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
    if args.command == "probes":
        return _probes(args)
    if args.command == "bench-summary":
        return _bench_summary(args)
    if args.command == "bench-render":
        return _bench_render(args)
    if args.command == "check-claims":
        return _check_claims(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())

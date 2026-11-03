"""Statistical power, confidence-interval and stability analysis (issue #15).

Standard library only (decisions/0004-evaluation-harness-language.md).

`power` consumes an Evaluation Report written by `harness.py run` and, for the overall stratum
and every covered CWE stratum, reports:
  * Wilson score intervals for precision, recall and safe-code false-positive rate;
  * the minimum detectable effect (MDE): the smallest absolute change in a proportion that a
    two-sided test at `alpha` detects with probability `power` given the stratum's n;
  * a pre-registration-style planning target `required_n`: the smallest n whose worst-case
    (p = 0.5) Wilson half-width is <= `margin`. Using the worst case keeps the target independent
    of observed results, so a stratum cannot look "powered" just because it happened to score 1.0.

A stratum is UNDERPOWERED when n_vulnerable < required_n, or when any defined metric's
observed Wilson half-width exceeds `margin`.

`stability` consumes a repeated-measurement CSV (e.g. eval/benchmark_data.csv) and reports
mean / sample stdev / coefficient of variation (CV) per numeric column.
"""

from __future__ import annotations

import csv
import math
import statistics
from statistics import NormalDist

_TP, _FN, _FP, _TN = "true_positive", "false_negative", "false_positive", "true_negative"
_EXCLUDED = ("parse_coverage_gap", "cwe_not_covered")  # never in a denominator (metrics.py, FR-002)


def _z(confidence: float) -> float:
    if not 0.0 < confidence < 1.0:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    return NormalDist().inv_cdf(1.0 - (1.0 - confidence) / 2.0)


def wilson_interval(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion; (0, 1) when n == 0 (no information)."""
    if n < 0 or successes < 0 or successes > n:
        raise ValueError(f"invalid binomial counts: successes={successes}, n={n}")
    if n == 0:
        return (0.0, 1.0)
    z = _z(confidence)
    p = successes / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    # Exact endpoints at the extremes avoid float residue like 0.9999999999.
    lo = 0.0 if successes == 0 else max(0.0, center - half)
    hi = 1.0 if successes == n else min(1.0, center + half)
    return (lo, hi)


def wilson_half_width(successes: int, n: int, confidence: float = 0.95) -> float:
    lo, hi = wilson_interval(successes, n, confidence)
    return (hi - lo) / 2.0


def minimum_detectable_effect(
    n: int, p: float, alpha: float = 0.05, power: float = 0.80
) -> float | None:
    """Normal-approximation MDE for one proportion: (z_{1-a/2} + z_{power}) * sqrt(p(1-p)/n).

    A degenerate p (0 or 1) has zero sample variance, which would claim infinite sensitivity;
    fall back to the worst case p = 0.5 instead. None when n == 0.
    """
    if n <= 0:
        return None
    if not 0.0 < power < 1.0:
        raise ValueError(f"power must be in (0, 1), got {power}")
    variance = p * (1 - p)
    if variance <= 0.0:
        variance = 0.25
    effect = (_z(1.0 - alpha) + NormalDist().inv_cdf(power)) * math.sqrt(variance / n)
    return min(1.0, effect)


def required_sample_size(margin: float, confidence: float = 0.95) -> int:
    """Smallest n whose worst-case Wilson half-width (over all k) is <= margin."""
    if not 0.0 < margin < 0.5:
        raise ValueError(f"margin must be in (0, 0.5), got {margin}")
    z = _z(confidence)
    # At p = 0.5 the Wilson half-width is z / (2 * sqrt(n + z^2)), so n >= z^2/(4m^2) - z^2.
    # Start just below that closed form and walk upward to absorb float rounding.
    n = max(1, math.floor(z * z / (4 * margin * margin) - z * z) - 1)
    while max(wilson_half_width(k, n, confidence) for k in (n // 2, (n + 1) // 2)) > margin:
        n += 1
    return n


def _metric(k: int, n: int, confidence: float, alpha: float, power: float) -> dict:
    point = k / n if n else None
    lo, hi = wilson_interval(k, n, confidence)
    return {
        "k": k,
        "n": n,
        "point": point,
        "ci_low": lo,
        "ci_high": hi,
        "half_width": (hi - lo) / 2.0,
        "mde": minimum_detectable_effect(n, point if point is not None else 0.5, alpha, power),
    }


def _stratum(name: str, counts: dict, params: dict) -> dict:
    tp, fn, fp, tn = (int(counts.get(key, 0)) for key in (_TP, _FN, _FP, _TN))
    conf, alpha, pw, margin, req = (
        params["confidence"], params["alpha"], params["power"], params["margin"], params["required_n"]
    )
    metrics = {
        "precision": _metric(tp, tp + fp, conf, alpha, pw),
        "recall": _metric(tp, tp + fn, conf, alpha, pw),
        "safe_code_false_positive_rate": _metric(fp, fp + tn, conf, alpha, pw),
    }
    n_vulnerable = tp + fn
    n_safe = fp + tn
    mcc_denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = max(-1.0, min(1.0, (tp * tn - fp * fn) / math.sqrt(mcc_denom))) if mcc_denom > 0 else 0.0
    reasons = []
    if n_vulnerable < req:
        reasons.append(f"n_vulnerable={n_vulnerable} < required_n={req}")
    for metric_name, m in metrics.items():
        if m["n"] and m["half_width"] > margin:
            reasons.append(f"{metric_name} half_width={m['half_width']:.3f} > {margin}")
    return {
        "stratum": name,
        "n_vulnerable": n_vulnerable,
        "n_safe": n_safe,
        "excluded": sum(int(counts.get(key, 0)) for key in _EXCLUDED),
        "mcc": mcc,
        "metrics": metrics,
        "underpowered": bool(reasons),
        "underpowered_reasons": reasons,
        "additional_vulnerable_needed": max(0, req - n_vulnerable),
    }


def analyze_report(
    report: dict,
    confidence: float = 0.95,
    power: float = 0.80,
    margin: float = 0.15,
) -> dict:
    """Power matrix for an Evaluation Report dict (contracts/evaluation-report-schema.md)."""
    try:
        metrics = report["metrics"]
        overall_counts = metrics["overall"]["sample_outcome_counts"]
        by_cwe = metrics.get("by_cwe", {})
        cwe_counts = {cwe: m["sample_outcome_counts"] for cwe, m in by_cwe.items()}
    except (KeyError, TypeError) as e:
        raise ValueError(f"not an evaluation report (missing {e})") from e

    params = {
        "confidence": confidence,
        "alpha": 1.0 - confidence,
        "power": power,
        "margin": margin,
        "required_n": required_sample_size(margin, confidence),
    }
    strata = [_stratum("overall", overall_counts, params)]
    strata += [_stratum(cwe, cwe_counts[cwe], params) for cwe in sorted(cwe_counts)]
    return {
        "source": {
            "flowscope_build": report.get("flowscope_build"),
            "dataset": report.get("dataset"),
        },
        "parameters": params,
        "strata": strata,
        "summary": {
            "strata": len(strata),
            "underpowered_strata": sum(1 for s in strata if s["underpowered"]),
            "additional_vulnerable_needed": sum(
                s["additional_vulnerable_needed"] for s in strata if s["stratum"] != "overall"
            ),
        },
    }


def _fmt_metric(m: dict) -> str:
    if not m["n"]:
        return "n/a"
    return f"{m['point']:.3f} [{m['ci_low']:.3f}, {m['ci_high']:.3f}] ±{m['half_width']:.3f}"


def _fmt_mde(m: dict) -> str:
    return "n/a" if m["mde"] is None else f"{m['mde']:.3f}"


def render_power_markdown(analysis: dict) -> str:
    p = analysis["parameters"]
    src = analysis["source"]
    dataset = src.get("dataset") or {}
    lines = [
        "# Statistical Power Analysis",
        "",
        f"- **Build:** `{src.get('flowscope_build')}`",
        f"- **Dataset:** `{dataset.get('format')}` / `{dataset.get('version')}`",
        f"- **Confidence:** {p['confidence']:.2f} (Wilson score) · **Power:** {p['power']:.2f}"
        f" · **Target margin:** ±{p['margin']:.3f} · **Required n per stratum:** {p['required_n']}",
        "",
        "| Stratum | n vuln | n safe | Precision [95% CI] | Recall [95% CI] | Safe FP rate [95% CI]"
        " | MCC | Recall MDE | Status |",
        "|---|---:|---:|---|---|---|---:|---:|---|",
    ]
    for s in analysis["strata"]:
        m = s["metrics"]
        status = (
            f"UNDERPOWERED (+{s['additional_vulnerable_needed']} vuln)" if s["underpowered"] else "ok"
        )
        lines.append(
            f"| {s['stratum']} | {s['n_vulnerable']} | {s['n_safe']} | {_fmt_metric(m['precision'])}"
            f" | {_fmt_metric(m['recall'])} | {_fmt_metric(m['safe_code_false_positive_rate'])}"
            f" | {s.get('mcc', 0.0):.3f} | {_fmt_mde(m['recall'])} | {status} |"
        )
    summary = analysis["summary"]
    lines += [
        "",
        f"**Underpowered strata:** {summary['underpowered_strata']} / {summary['strata']}"
        f" · **Additional vulnerable samples needed (per-CWE):** {summary['additional_vulnerable_needed']}",
        "",
    ]
    return "\n".join(lines)


def _to_float(value: str) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def analyze_stability(csv_path: str, cv_threshold_pct: float = 5.0) -> dict:
    """Per-column mean / sample stdev / CV for a repeated-measurement CSV.

    Columns with any non-numeric cell are skipped. CV is None when the mean is 0 (undefined);
    such columns are only considered unstable if their stdev is non-zero.
    """
    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if len(rows) < 2:
        raise ValueError(f"{csv_path}: need at least 2 measurement rows, got {len(rows)}")

    columns = []
    for name in rows[0].keys():
        values = [_to_float(r.get(name)) for r in rows]
        if any(v is None for v in values):
            continue
        mean = statistics.fmean(values)
        stdev = statistics.stdev(values)
        cv = None if mean == 0 else abs(stdev / mean) * 100.0
        stable = (stdev == 0.0) if cv is None else cv <= cv_threshold_pct
        columns.append(
            {
                "column": name,
                "n": len(values),
                "mean": mean,
                "stdev": stdev,
                "min": min(values),
                "max": max(values),
                "cv_pct": cv,
                "stable": stable,
            }
        )
    return {
        "source": csv_path,
        "parameters": {"cv_threshold_pct": cv_threshold_pct},
        "columns": columns,
        "summary": {
            "columns": len(columns),
            "unstable_columns": sum(1 for c in columns if not c["stable"]),
        },
    }


def render_stability_markdown(analysis: dict) -> str:
    lines = [
        "# Measurement Stability",
        "",
        f"- **Source:** `{analysis['source']}`",
        f"- **CV threshold:** {analysis['parameters']['cv_threshold_pct']:.2f}%",
        "",
        "| Column | n | Mean | Stdev | Min | Max | CV % | Status |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for c in analysis["columns"]:
        cv = "n/a" if c["cv_pct"] is None else f"{c['cv_pct']:.2f}"
        lines.append(
            f"| {c['column']} | {c['n']} | {c['mean']:.4f} | {c['stdev']:.4f} | {c['min']:.4f}"
            f" | {c['max']:.4f} | {cv} | {'ok' if c['stable'] else 'UNSTABLE'} |"
        )
    s = analysis["summary"]
    lines += ["", f"**Unstable columns:** {s['unstable_columns']} / {s['columns']}", ""]
    return "\n".join(lines)

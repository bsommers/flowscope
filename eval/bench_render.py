"""Marker-block renderer for README.md and docs/BENCHMARK_REPORT.md (BASE-01, D-09..D-13)."""

from __future__ import annotations

import os
import re
from typing import Any

ALLOWLIST: tuple[str, ...] = ("README.md", "docs/BENCHMARK_REPORT.md")

REQUIRED_BLOCKS: dict[str, set[str]] = {
    "README.md": {
        "badge-precision",
        "precision-inline",
        "synth-table",
        "synth-provenance",
        "synth-reading",
    },
    "docs/BENCHMARK_REPORT.md": {
        "precision-inline",
        "synth-table",
        "synth-provenance",
        "synth-reading",
    },
}

LANGUAGE_ORDER: tuple[str, ...] = ("python", "javascript", "typescript", "go")
LANGUAGE_LABELS: dict[str, str] = {
    "python": "Python",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "go": "Go",
}

_BEGIN_RE = re.compile(r"<!--\s*bench:begin\s+([A-Za-z0-9_-]+)\s*-->")
_END_RE = re.compile(r"<!--\s*bench:end\s+([A-Za-z0-9_-]+)\s*-->")
_HIST_BEGIN_RE = re.compile(r"<!--\s*bench:historical:begin\s*-->")
_HIST_END_RE = re.compile(r"<!--\s*bench:historical:end\s*-->")
_HIST_DATE_RE = re.compile(r"as of 20\d{2}-\d{2}-\d{2}", re.IGNORECASE)


def agreement_phrase(mcc: float) -> str:
    """Plain-language band for an MCC in [-1, 1]."""
    if mcc >= 0.5:
        return "strong agreement"
    if mcc >= 0.2:
        return "modest agreement"
    if mcc > 0.05:
        return "weak agreement"
    if mcc >= -0.05:
        return "no better than chance"
    return "disagreement with the labels"


def render_reading(summary: dict[str, Any]) -> str:
    """How to use precision, recall, F1, and MCC on this summary."""
    pooled = summary["pooled"]
    langs = summary["languages"]
    alerts = int(pooled["tp"]) + int(pooled["fp"])
    gold = int(pooled["tp"]) + int(pooled["fn"])
    pooled_phrase = agreement_phrase(float(pooled["mcc"]))
    parts = [
        (
            f"Precision is the share of alerts that match a gold bug "
            f"({int(pooled['tp'])} of {alerts}, {float(pooled['precision']) * 100:.1f}%). "
            f"Recall is the share of gold bugs found "
            f"({int(pooled['tp'])} of {gold}, {float(pooled['recall']) * 100:.1f}%). "
            f"F1 ({float(pooled['f1']):.2f}) blends those two and stays positive whenever both are positive. "
            f"MCC is the correlation of alerts with labels once safe cases count: "
            f"+1 is perfect agreement, 0 is chance, and a negative value means the alerts and the labels disagree. "
            f"Pooled MCC is {float(pooled['mcc']):+.2f} ({pooled_phrase})."
        )
    ]
    if langs:
        worst_name, worst = min(langs.items(), key=lambda kv: float(kv[1]["mcc"]))
        worst_phrase = agreement_phrase(float(worst["mcc"]))
        if worst_phrase != pooled_phrase:
            label = LANGUAGE_LABELS.get(worst_name, worst_name.title())
            parts.append(
                f"{label} is the row where F1 and MCC part company: F1 is {float(worst['f1']):.2f}, "
                f"while MCC is {float(worst['mcc']):+.2f} ({worst_phrase}). "
                f"Use recall for missed bugs, precision for review noise, and MCC when you need to know "
                f"whether alerts track the labels."
            )
    parts.append(
        "True negatives are the safe-file count minus unmatched alerts, so an extra alert on a "
        "vulnerable file also lowers MCC."
    )
    return "\n\n".join(parts)


def badge_color(precision: float) -> str:
    if precision >= 0.85:
        return "brightgreen"
    if precision >= 0.70:
        return "yellow"
    return "orange"


def render_blocks(summary: dict[str, Any]) -> dict[str, str]:
    """Render all marker-block contents from `summary` only (never invokes the binary)."""
    pooled = summary["pooled"]
    langs = summary["languages"]
    ordered_langs = [l for l in LANGUAGE_ORDER if l in langs] + [
        l for l in sorted(langs.keys()) if l not in LANGUAGE_ORDER
    ]
    lang_names = ", ".join(LANGUAGE_LABELS.get(l, l.title()) for l in ordered_langs)

    pct = pooled["precision"] * 100.0
    color = badge_color(pooled["precision"])
    badge = (
        f"[![Synth Precision](https://img.shields.io/badge/Synth%20Precision-"
        f"{pct:.1f}%25-{color}.svg)](docs/BENCHMARK_REPORT.md)"
    )
    if lang_names:
        badge = (
            f"[![Synth Precision ({lang_names})](https://img.shields.io/badge/Synth%20Precision-"
            f"{pct:.1f}%25-{color}.svg)](docs/BENCHMARK_REPORT.md)"
        )

    precision_inline = f"{pct:.1f}%"

    rows = [
        "| Language | TP | FP | FN | TN | Precision | Recall | F1 | MCC | 9-Taint-CWE Recall |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    taint_tp_sum = 0
    taint_tot_sum = 0
    for lang in ordered_langs:
        entry = langs[lang]
        label = LANGUAGE_LABELS.get(lang, lang.title())
        taint = entry.get("taint_cwe_recall", {})
        t_tp = int(taint.get("tp", 0))
        t_tot = int(taint.get("total", 0))
        taint_tp_sum += t_tp
        taint_tot_sum += t_tot
        rows.append(
            f"| **{label}** | {entry['tp']} | {entry['fp']} | {entry['fn']} | {entry['tn']} | "
            f"{entry['precision']:.4f} | {entry['recall']:.4f} | {entry['f1']:.4f} | "
            f"{entry['mcc']:+.4f} | {t_tp}/{t_tot} |"
        )
    rows.append(
        f"| **Pooled** | {pooled['tp']} | {pooled['fp']} | {pooled['fn']} | {pooled['tn']} | "
        f"**{pooled['precision']:.4f}** | **{pooled['recall']:.4f}** | **{pooled['f1']:.4f}** | "
        f"**{pooled['mcc']:+.4f}** | {taint_tp_sum}/{taint_tot_sum} |"
    )
    synth_table = "\n".join(rows)

    version = summary.get("flowscope_version", "unknown")
    short_commit = str(summary.get("corpus", {}).get("commit", ""))[:8]
    synth_provenance = (
        f"*Generated from `eval/results/bench-summary.json` — Flowscope `v{version}` on "
        f"`bsommers/synth@{short_commit}` (negative controls included; matching rule: "
        f"`ruleId` + `uri` with ±3 line tolerance; wall-clock latency is deliberately not regenerated).* "
    ).strip()

    return {
        "badge-precision": badge,
        "precision-inline": precision_inline,
        "synth-table": synth_table,
        "synth-provenance": synth_provenance,
        "synth-reading": render_reading(summary),
    }


def apply_blocks(text: str, blocks: dict[str, str]) -> tuple[str, list[str], list[str]]:
    """Replace `<!-- bench:begin NAME -->...<!-- bench:end NAME -->` blocks.

    Returns `(new_text, unknown_names, pair_errors)`.
    """
    unknown: list[str] = []
    pair_errors: list[str] = []
    out_parts: list[str] = []
    pos = 0

    while True:
        m_begin = _BEGIN_RE.search(text, pos)
        if m_begin is None:
            # Check for stray end markers after pos
            m_stray_end = _END_RE.search(text, pos)
            if m_stray_end is not None:
                pair_errors.append(f"unmatched bench:end {m_stray_end.group(1)!r}")
            out_parts.append(text[pos:])
            break

        name = m_begin.group(1)
        m_stray_end = _END_RE.search(text, pos, m_begin.start())
        if m_stray_end is not None:
            pair_errors.append(f"unmatched bench:end {m_stray_end.group(1)!r}")

        m_end = _END_RE.search(text, m_begin.end())
        if m_end is None or m_end.group(1) != name:
            pair_errors.append(f"unmatched bench:begin {name!r}")
            out_parts.append(text[pos:])
            break

        nested = _BEGIN_RE.search(text, m_begin.end(), m_end.start())
        if nested is not None:
            pair_errors.append(f"nested bench:begin {nested.group(1)!r} inside {name!r}")
            out_parts.append(text[pos:])
            break

        out_parts.append(text[pos : m_begin.end()])
        if name not in blocks:
            unknown.append(name)
            out_parts.append(text[m_begin.end() : m_end.start()])
        else:
            existing_inner = text[m_begin.end() : m_end.start()]
            rendered = blocks[name]
            if "\n" in existing_inner or "\n" in rendered:
                out_parts.append(f"\n{rendered}\n")
            else:
                out_parts.append(rendered)
        out_parts.append(text[m_end.start() : m_end.end()])
        pos = m_end.end()

    return "".join(out_parts), sorted(set(unknown)), pair_errors


def check_historical_regions(text: str) -> list[str]:
    """Verify every historical region is properly paired and starts with a dated qualifier."""
    errors: list[str] = []
    pos = 0
    while True:
        m_begin = _HIST_BEGIN_RE.search(text, pos)
        if m_begin is None:
            if _HIST_END_RE.search(text, pos) is not None:
                errors.append("unmatched bench:historical:end")
            break
        if _HIST_END_RE.search(text, pos, m_begin.start()) is not None:
            errors.append("unmatched bench:historical:end")
        m_end = _HIST_END_RE.search(text, m_begin.end())
        if m_end is None:
            errors.append("unmatched bench:historical:begin")
            break
        body = text[m_begin.end() : m_end.start()]
        first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        if not _HIST_DATE_RE.search(first_line) or "historical" not in first_line.lower():
            errors.append(
                f"historical region missing dated qualifier ('as of 20YY-MM-DD' + 'historical') on first line: {first_line!r}"
            )
        pos = m_end.end()
    return errors


def _present_block_names(text: str) -> set[str]:
    return set(_BEGIN_RE.findall(text))


def check_docs(root: str, summary: dict[str, Any]) -> list[str]:
    """Return list of human-readable drift/marker/historical errors; empty means in sync."""
    blocks = render_blocks(summary)
    issues: list[str] = []

    for rel in ALLOWLIST:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            issues.append(f"{rel}: file not found")
            continue
        with open(path, "r", encoding="utf-8") as f:
            original = f.read()

        present = _present_block_names(original)
        missing = sorted(REQUIRED_BLOCKS[rel] - present)
        if missing:
            issues.append(f"{rel}: missing required blocks {missing}")

        updated, unknown, pair_errors = apply_blocks(original, blocks)
        for name in unknown:
            issues.append(f"{rel}: unknown marker {name!r}")
        for err in pair_errors:
            issues.append(f"{rel}: {err}")
        for err in check_historical_regions(original):
            issues.append(f"{rel}: {err}")

        if updated != original:
            issues.append(f"{rel}: generated blocks out of date (run bench-render --write)")

    return issues


def write_docs(root: str, summary: dict[str, Any]) -> list[str]:
    """Rewrite allowlisted docs in place and return paths modified."""
    blocks = render_blocks(summary)
    changed: list[str] = []
    for rel in ALLOWLIST:
        path = os.path.join(root, rel)
        with open(path, "r", encoding="utf-8") as f:
            original = f.read()
        updated, unknown, pair_errors = apply_blocks(original, blocks)
        if unknown or pair_errors:
            raise ValueError(f"{rel}: marker errors: unknown={unknown}, pair_errors={pair_errors}")
        if updated != original:
            with open(path, "w", encoding="utf-8") as f:
                f.write(updated)
            changed.append(rel)
    return changed

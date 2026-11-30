"""Tests for CI workflow structure, fork-safety, and docs-honesty checks (FRONT-01, OPS-01)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

import harness  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
PROBE_GATE_YML = REPO_ROOT / ".github" / "workflows" / "probe-gate.yml"
BENCH_YML = REPO_ROOT / ".github" / "workflows" / "bench.yml"


def _load_workflow(path: Path) -> dict:
    assert path.is_file(), f"missing workflow file: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _get_triggers(doc: dict) -> dict:
    # PyYAML (YAML 1.1) parses unquoted `on:` as boolean True.
    if "on" in doc:
        triggers = doc["on"]
    elif True in doc:
        triggers = doc[True]
    else:
        raise AssertionError("workflow has no 'on' triggers key")
    assert isinstance(triggers, dict)
    return triggers


def _all_run_scripts(job: dict) -> list[str]:
    return [step["run"] for step in job.get("steps", []) if "run" in step]


def test_probe_gate_workflow_safety_and_triggers():
    raw = PROBE_GATE_YML.read_text(encoding="utf-8")
    doc = _load_workflow(PROBE_GATE_YML)
    triggers = _get_triggers(doc)

    assert {"push", "pull_request", "workflow_dispatch"}.issubset(triggers.keys())
    for event_name, cfg in triggers.items():
        if isinstance(cfg, dict):
            assert "paths" not in cfg, f"{event_name} must not define 'paths'"
            assert "paths-ignore" not in cfg, f"{event_name} must not define 'paths-ignore'"

    assert doc.get("permissions") == {"contents": "read"}
    assert set(doc.get("jobs", {}).keys()) == {"probe-gate", "docs-honesty"}

    for forbidden in (
        "secrets.",
        "FLOWSCOPE_PROBE_BASELINE",
        "--update-baseline",
        "--write",
        "pip install",
        "npm install",
        "cargo install",
    ):
        assert forbidden not in raw, f"probe-gate.yml must not contain {forbidden!r}"


def test_probe_gate_job_structure():
    doc = _load_workflow(PROBE_GATE_YML)
    job = doc["jobs"]["probe-gate"]
    assert job.get("runs-on") == "ubuntu-latest"

    runs = _all_run_scripts(job)
    assert any("cargo test --test probe_gate" in r for r in runs)
    assert any("eval/harness.py probes" in r and "--check" in r for r in runs)
    for step in job.get("steps", []):
        env = step.get("env") or {}
        assert "FLOWSCOPE_PROBE_BASELINE" not in env


def test_docs_honesty_job_structure():
    doc = _load_workflow(PROBE_GATE_YML)
    job = doc["jobs"]["docs-honesty"]
    assert job.get("runs-on") == "ubuntu-latest"

    runs = _all_run_scripts(job)
    assert any("bench-render --check" in r for r in runs)
    assert any("check-claims" in r for r in runs)
    assert any("check_planning_sync.sh" in r for r in runs)


def test_docs_honesty_commands_pass_locally():
    assert harness.main(["bench-render", "--check", "--root", str(REPO_ROOT)]) == 0
    assert harness.main(["check-claims", "--root", str(REPO_ROOT)]) == 0
    proc = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "check_planning_sync.sh")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_bench_workflow_fork_safe_structure():
    doc = _load_workflow(BENCH_YML)
    triggers = _get_triggers(doc)
    assert "workflow_dispatch" in triggers

    job = doc["jobs"]["benchmark-stability"]
    assert job.get("runs-on") == ["self-hosted", "linux", "vm"]

    steps = job["steps"]
    synth_steps = [s for s in steps if s.get("id") == "synth"]
    assert len(synth_steps) == 1
    synth_run = synth_steps[0]["run"]
    assert "::notice::" in synth_run
    assert "have_synth=false" in synth_run
    assert "have_synth=true" in synth_run
    assert "remote remove origin" in synth_run
    assert synth_run.index("SYNTH_TOKEN") < synth_run.index("rm -rf")
    assert synth_run.index("exit 0") < synth_run.index("rm -rf")

    compile_steps = [s for s in steps if "audit_compilation.sh" in s.get("run", "")]
    assert len(compile_steps) == 1
    assert compile_steps[0].get("env", {}).get("HAVE_SYNTH") == "${{ steps.synth.outputs.have_synth }}"

    drift_steps = [s for s in steps if "bench-summary" in s.get("run", "") and "--check" in s.get("run", "")]
    assert len(drift_steps) == 1
    assert drift_steps[0].get("if") == "steps.synth.outputs.have_synth == 'true'"

    skip_notices = [
        s
        for s in steps
        if s.get("if") == "steps.synth.outputs.have_synth != 'true'"
        and "::notice::" in s.get("run", "")
    ]
    assert len(skip_notices) == 1


def test_bench_synth_clone_step_skips_cleanly_with_empty_token(tmp_path):
    doc = _load_workflow(BENCH_YML)
    synth_step = next(s for s in doc["jobs"]["benchmark-stability"]["steps"] if s.get("id") == "synth")
    script = synth_step["run"]

    fixtures_dir = tmp_path / "tests" / "fixtures"
    fixtures_dir.mkdir(parents=True)
    (fixtures_dir / "SYNTH_COMMIT").write_text("0000000000000000000000000000000000000000\n", encoding="utf-8")
    sentinel = fixtures_dir / "synth" / "sentinel.txt"
    sentinel.parent.mkdir(parents=True)
    sentinel.write_text("keep-me\n", encoding="utf-8")

    github_output = tmp_path / "github_output.txt"
    github_output.write_text("", encoding="utf-8")

    env = dict(os.environ)
    env["SYNTH_TOKEN"] = ""
    env["GITHUB_OUTPUT"] = str(github_output)

    proc = subprocess.run(
        ["bash", "-c", script],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "::notice::" in proc.stdout
    assert "have_synth=false" in github_output.read_text(encoding="utf-8").splitlines()
    assert sentinel.is_file(), "skip path must exit before rm -rf tests/fixtures/synth"

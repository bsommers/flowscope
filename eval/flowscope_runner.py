"""Invokes a flowscope binary as a subprocess and parses its SARIF output.

The sole point of contact between the harness and flowscope's external CLI/SARIF contract
(contracts/harness-cli-interface.md) - the harness never touches flowscope's internals.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field

# flowscope's own default rule-loading path (src/cli/mod.rs's default_rules_dir) is relative to
# the *subprocess's* CWD, not the binary's location - since the harness invokes flowscope from
# eval/ (or wherever it's run from), FLOWSCOPE_RULES_DIR must be pinned explicitly to this
# checkout's rules/python/, the same directory eval/coverage.py reads for CWE enumeration
# (research.md #6). This assumes the flowscope binary under evaluation was built from this same
# checkout (true for every user story's Independent Test, including the two-binaries-from-two-
# commits case in User Story 4, since a rule file's *content* doesn't change across commits that
# only touch detection logic elsewhere, and no roadmap phase to date has changed rules/python/'s
# CWE set - a real cross-repo evaluation is out of this feature's scope).
_RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "python")


@dataclass(frozen=True)
class CodeFlowStep:
    uri: str
    start_line: int
    message: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    uri: str
    start_line: int
    code_flow_steps: tuple[CodeFlowStep, ...] = field(default_factory=tuple)

    @property
    def source_step(self) -> CodeFlowStep | None:
        """The code-flow step whose message begins 'source:'."""
        for step in self.code_flow_steps:
            if step.message.startswith("source:"):
                return step
        return None

    @property
    def sink_step(self) -> CodeFlowStep | None:
        """The code-flow step whose message begins "sink:" (the stable convention every
        current rule's output uses - contracts/sample-outcome-classification.md)."""
        for step in self.code_flow_steps:
            if step.message.startswith("sink:"):
                return step
        return None


@dataclass(frozen=True)
class Notification:
    descriptor_id: str | None  # None for a parse/read error; "flowscope/coverage-gap" otherwise
    message: str
    uri: str | None


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    notifications: tuple[Notification, ...]

    def has_parse_or_coverage_gap_for(self, files: tuple[str, ...]) -> bool:
        return any(n.uri is not None and any(n.uri.endswith(f) for f in files) for n in self.notifications)


def flowscope_version(flowscope_bin: str) -> str:
    out = subprocess.run([flowscope_bin, "--version"], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def scan(flowscope_bin: str, directory: str) -> ScanResult:
    """Runs `flowscope scan <directory>` and parses its SARIF stdout."""
    env = dict(os.environ, FLOWSCOPE_RULES_DIR=_RULES_DIR)
    proc = subprocess.run(
        [flowscope_bin, "scan", "--source-mode", "all-params", directory],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return _parse_sarif(json.loads(proc.stdout))


def scan_with_rusage(flowscope_bin: str, directory: str) -> tuple[ScanResult, int]:
    """Like `scan`, but also returns that one invocation's own peak RSS in bytes.

    `resource.getrusage(RUSAGE_CHILDREN)` is a cumulative running maximum across every child a
    process has ever reaped, not a per-call figure, so it cannot isolate one invocation's peak
    memory once more than one child has run. `os.wait4` reaps this specific child directly and
    returns its own `rusage`, sidestepping that problem entirely (research.md #7).
    """
    env = dict(os.environ, FLOWSCOPE_RULES_DIR=_RULES_DIR)
    proc = subprocess.Popen(
        [flowscope_bin, "scan", "--source-mode", "all-params", directory],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True, env=env,
    )
    stdout = proc.stdout.read()
    _pid, _status, rusage = os.wait4(proc.pid, 0)
    peak_memory_bytes = rusage.ru_maxrss * 1024  # ru_maxrss is kilobytes on Linux
    return _parse_sarif(json.loads(stdout)), peak_memory_bytes


def _parse_code_flow_steps(result: dict) -> list[CodeFlowStep]:
    """Extract codeFlow steps from a single SARIF result."""
    steps: list[CodeFlowStep] = []
    for code_flow in result.get("codeFlows", []):
        for thread_flow in code_flow.get("threadFlows", []):
            for loc in thread_flow.get("locations", []):
                loc_obj = loc.get("location", {})
                phys = loc_obj.get("physicalLocation", loc.get("physicalLocation", {}))
                msg_text = (
                    loc_obj.get("message", {}).get("text", "")
                    or loc.get("message", {}).get("text", "")
                )
                steps.append(
                    CodeFlowStep(
                        uri=phys.get("artifactLocation", {}).get("uri", ""),
                        start_line=phys.get("region", {}).get("startLine", 1),
                        message=msg_text,
                    )
                )
    return steps


def _parse_single_finding(result: dict) -> Finding:
    """Construct a Finding from a SARIF result dictionary."""
    primary = result["locations"][0]["physicalLocation"]
    steps = _parse_code_flow_steps(result)
    return Finding(
        rule_id=result["ruleId"],
        uri=primary["artifactLocation"]["uri"],
        start_line=primary["region"]["startLine"],
        code_flow_steps=tuple(steps),
    )


def _parse_notifications(run: dict) -> list[Notification]:
    """Extract invocation notifications from a SARIF run."""
    notifications: list[Notification] = []
    for invocation in run.get("invocations", []):
        for note in invocation.get("toolExecutionNotifications", []):
            descriptor = note.get("descriptor")
            uri = None
            locations = note.get("locations") or []
            if locations:
                uri = locations[0]["physicalLocation"]["artifactLocation"]["uri"]
            notifications.append(
                Notification(
                    descriptor_id=descriptor["id"] if descriptor else None,
                    message=note["message"]["text"],
                    uri=uri,
                )
            )
    return notifications


def _parse_sarif(doc: dict) -> ScanResult:
    run = doc["runs"][0]
    findings = [_parse_single_finding(r) for r in run.get("results", [])]
    notifications = _parse_notifications(run)
    return ScanResult(findings=tuple(findings), notifications=tuple(notifications))

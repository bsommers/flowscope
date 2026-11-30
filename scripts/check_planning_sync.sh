#!/usr/bin/env bash
# scripts/check_planning_sync.sh
# Asserts that canonical ROADMAP.md / STATE.md and derived CHECKPOINT / BACKLOG docs
# agree on shipped v0.4.4-v0.4.6 point releases and in-progress milestone v0.5.0.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

# file|extended regex (matched case-insensitively with grep -Eiq)
CHECKS=(
    ".planning/ROADMAP.md|v0\\.4\\.4[-–]v0\\.4\\.6.*shipped"
    ".planning/ROADMAP.md|v0\\.5\\.0.*in progress"
    ".planning/STATE.md|v0\\.4\\.4[-–]v0\\.4\\.6.*shipped"
    ".planning/STATE.md|^milestone: v0\\.5\\.0"
    ".planning/CHECKPOINT.md|v0\\.4\\.4[-–]v0\\.4\\.6.*shipped"
    ".planning/CHECKPOINT.md|v0\\.5\\.0.*in[- ]progress|in[- ]progress.*v0\\.5\\.0"
    "docs/CHECKPOINT.md|v0\\.4\\.4[-–]v0\\.4\\.6.*shipped"
    "docs/CHECKPOINT.md|v0\\.5\\.0.*in[- ]progress|in[- ]progress.*v0\\.5\\.0"
    "docs/BACKLOG.md|v0\\.4\\.4[-–]v0\\.4\\.6.*shipped"
    "docs/BACKLOG.md|v0\\.5\\.0.*in[- ]progress|in[- ]progress.*v0\\.5\\.0"
)

FAILED=0
for entry in "${CHECKS[@]}"; do
    file="${entry%%|*}"
    pattern="${entry#*|}"
    if [ ! -f "${file}" ] || ! grep -Eiq -- "${pattern}" "${file}"; then
        echo "MISMATCH: ${file} does not match required planning state (pattern: ${pattern})"
        FAILED=1
    fi
done

if [ "${FAILED}" -ne 0 ]; then
    echo "Planning sync check FAILED." >&2
    exit 1
fi
echo "Planning sync check passed: all 5 planning/docs files agree on v0.4.4-v0.4.6 shipped and v0.5.0 in progress."

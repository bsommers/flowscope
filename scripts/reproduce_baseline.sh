#!/usr/bin/env bash
# scripts/reproduce_baseline.sh
# Re-derives the 60-probe gate and per-language synth P/R rescoring from a fresh clone.
# Exit codes: 0 ok, 1 a check failed, 3 synth unavailable or at wrong commit.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

SKIP_SYNTH=0
REGENERATE=0

usage() {
    cat <<'EOF'
Usage: scripts/reproduce_baseline.sh [OPTIONS]

Build flowscope, reproduce the 60-probe gate and per-language synth rescoring,
and verify both against committed baselines.

Options:
  --skip-synth   Skip synth-corpus rescoring (still runs probes and bench-render --check)
  --regenerate   Re-freeze probe baseline.json, bench-summary.json, and rendered docs
  --help         Show this help message and exit 0
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-synth)
            SKIP_SYNTH=1
            shift
            ;;
        --regenerate)
            REGENERATE=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

echo "[1/4] Building flowscope (release)..."
cargo build --release -q
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
FLOWSCOPE_BIN="${TARGET_DIR}/release/flowscope"
if [ ! -x "${FLOWSCOPE_BIN}" ]; then
    echo "error: built binary not found at ${FLOWSCOPE_BIN}" >&2
    exit 1
fi

echo "[2/4] Running 60-probe gate..."
if [ "${REGENERATE}" -eq 1 ]; then
    python3 eval/harness.py probes --flowscope-bin "${FLOWSCOPE_BIN}" --update-baseline
else
    python3 eval/harness.py probes --flowscope-bin "${FLOWSCOPE_BIN}" --check
fi

echo "[3/4] Synth-corpus rescoring..."
if [ "${SKIP_SYNTH}" -eq 1 ]; then
    echo "synth rescoring: SKIPPED (--skip-synth requested)"
else
    PIN="$(tr -d '[:space:]' < tests/fixtures/SYNTH_COMMIT)"
    SYNTH_DIR="${REPO_ROOT}/tests/fixtures/synth"
    if [ ! -d "${SYNTH_DIR}/corpus" ]; then
        if [ -d "${SYNTH_DIR}" ]; then
            echo "error: ${SYNTH_DIR} exists without corpus/; refusing to overwrite" >&2
            exit 3
        fi
        export GIT_TERMINAL_PROMPT=0
        if [ -n "${SYNTH_TOKEN:-}" ]; then
            AUTH_B64="$(printf 'x-access-token:%s' "${SYNTH_TOKEN}" | base64 | tr -d '\n')"
            export GIT_CONFIG_COUNT=1
            export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
            export GIT_CONFIG_VALUE_0="Authorization: Basic ${AUTH_B64}"
        fi
        if ! git init -q "${SYNTH_DIR}" \
            || ! git -C "${SYNTH_DIR}" remote add origin "https://github.com/bsommers/synth.git" \
            || ! git -C "${SYNTH_DIR}" fetch -q --depth 1 origin "${PIN}" \
            || ! git -C "${SYNTH_DIR}" checkout -q FETCH_HEAD; then
            echo "error: failed to fetch private bsommers/synth corpus at ${PIN}; set SYNTH_TOKEN with a read-only token or rerun with --skip-synth" >&2
            exit 3
        fi
        git -C "${SYNTH_DIR}" remote remove origin
        unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 AUTH_B64 || true
    fi

    if [ -d "${SYNTH_DIR}/.git" ]; then
        HEAD_SHA="$(git -C "${SYNTH_DIR}" rev-parse HEAD)"
        if [ "${HEAD_SHA}" != "${PIN}" ]; then
            echo "error: existing ${SYNTH_DIR} is at ${HEAD_SHA}, expected pinned commit ${PIN}" >&2
            exit 3
        fi
    fi

    if [ "${REGENERATE}" -eq 1 ]; then
        python3 eval/harness.py bench-summary --flowscope-bin "${FLOWSCOPE_BIN}" --out eval/results/bench-summary.json
        python3 eval/harness.py bench-render --write
    else
        python3 eval/harness.py bench-summary --flowscope-bin "${FLOWSCOPE_BIN}" --check
    fi
fi

echo "[4/4] Checking rendered benchmark docs..."
python3 eval/harness.py bench-render --check
echo "reproduction OK"

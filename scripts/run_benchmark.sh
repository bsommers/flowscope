#!/usr/bin/env bash
# Flowscope Benchmark & Evaluation Runner
# Default dataset is synthetic smoke data (eval/data/sample_*.jsonl); supply real datasets via arguments.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DATASET="${1:-${REPO_ROOT}/eval/data/sample_diversevul.jsonl}"
FORMAT="${2:-diversevul}"
VERSION="${3:-diversevul-sample-v1}"
OUT_FILE="${4:-${REPO_ROOT}/eval/results/benchmark-$(date +%Y%m%d-%H%M%S).json}"

echo "======================================================================"
echo "          FLOWSCOPE REPRODUCIBLE BENCHMARK RUNNER                     "
echo "======================================================================"
echo "Repo Root:        ${REPO_ROOT}"
echo "Dataset:          ${DATASET}"
echo "Format:           ${FORMAT}"
echo "Version Label:    ${VERSION}"
echo "Output Report:    ${OUT_FILE}"
echo "======================================================================"

# 1. Ensure release binary is built
echo "[1/3] Building flowscope (release profile)..."
cargo build --release --manifest-path "${REPO_ROOT}/Cargo.toml"

FLOWSCOPE_BIN="${REPO_ROOT}/target/release/flowscope"
mkdir -p "${REPO_ROOT}/eval/results"

# 2. Run evaluation harness
echo "[2/3] Executing evaluation harness against dataset..."
python3 "${REPO_ROOT}/eval/harness.py" run \
  --flowscope-bin "${FLOWSCOPE_BIN}" \
  --dataset "${DATASET}" \
  --dataset-format "${FORMAT}" \
  --dataset-version "${VERSION}" \
  --out "${OUT_FILE}"

# 3. Print summary report
echo ""
echo "[3/3] Benchmark Evaluation Complete!"
echo "======================================================================"
echo "Results written to: ${OUT_FILE}"
echo "======================================================================"

if command -v jq >/dev/null 2>&1; then
  echo ""
  echo "--- Overall Summary ---"
  jq -r '{
    started_at: .started_at,
    dataset_version: .dataset.version,
    flowscope_build: .flowscope_build,
    precision: .metrics.overall.precision,
    recall: .metrics.overall.recall,
    f1: .metrics.overall.f1,
    mcc: .metrics.overall.mcc,
    true_positives: .sample_outcome_counts.true_positive,
    false_positives: .sample_outcome_counts.false_positive,
    false_negatives: .sample_outcome_counts.false_negative,
    true_negatives: .sample_outcome_counts.true_negative
  }' "${OUT_FILE}"

  echo ""
  echo "--- Per-CWE Performance ---"
  jq -r '
    ["CWE", "Precision", "Recall", "F1", "MCC", "TP", "FP", "FN", "TN"],
    ["---", "---------", "------", "--", "---", "--", "--", "--", "--"],
    (.metrics.by_cwe | to_entries[] | [
      .key,
      ((.value.precision * 1000 | round) / 1000),
      ((.value.recall * 1000 | round) / 1000),
      ((.value.f1 * 1000 | round) / 1000),
      ((.value.mcc * 1000 | round) / 1000),
      .value.sample_outcome_counts.true_positive,
      .value.sample_outcome_counts.false_positive,
      .value.sample_outcome_counts.false_negative,
      .value.sample_outcome_counts.true_negative
    ]) | @tsv
  ' "${OUT_FILE}" | column -t
fi

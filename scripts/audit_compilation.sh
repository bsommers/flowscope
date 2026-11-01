#!/usr/bin/env bash
# scripts/audit_compilation.sh
# Validates syntax and compilability across all polyglot fixtures in tests/fixtures/.
# Bypasses intentional syntax errors (e.g. tests/fixtures/edge_cases/syntax_error.py).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIXTURES_DIR="${1:-${REPO_ROOT}/tests/fixtures}"

INTENTIONAL_ERROR="tests/fixtures/edge_cases/syntax_error.py"

TOTAL_CHECKED=0
TOTAL_PASSED=0
TOTAL_FAILED=0
FAILED_FILES=()

echo "=================================================="
echo "Flowscope Corpus Syntax & Compilation Validation"
echo "Target directory: ${FIXTURES_DIR}"
echo "=================================================="

# 1. Python (.py)
if command -v python3 >/dev/null 2>&1; then
    py_count=0
    py_pass=0
    py_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        if [[ "${rel_path}" == "${INTENTIONAL_ERROR}" ]]; then
            # Verify that the intentional error actually fails compilation
            if python3 -m py_compile "${file}" >/dev/null 2>&1; then
                echo "FAIL [Intentional error parsed unexpectedly]: ${rel_path}"
                py_fail=$((py_fail + 1))
                FAILED_FILES+=("${rel_path} (expected syntax error, but passed)")
            fi
            continue
        fi
        py_count=$((py_count + 1))
        if python3 -m py_compile "${file}" >/dev/null 2>&1; then
            py_pass=$((py_pass + 1))
        else
            echo "FAIL [Python]: ${rel_path}"
            py_fail=$((py_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.py")
    echo "Python (.py):       ${py_pass}/${py_count} passed (${py_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + py_count))
    TOTAL_PASSED=$((TOTAL_PASSED + py_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + py_fail))
else
    echo "Python (.py):       SKIPPED (python3 not found)"
fi

# 2. JavaScript (.js)
if command -v node >/dev/null 2>&1; then
    js_count=0
    js_pass=0
    js_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        js_count=$((js_count + 1))
        if node --check "${file}" >/dev/null 2>&1; then
            js_pass=$((js_pass + 1))
        else
            echo "FAIL [JavaScript]: ${rel_path}"
            js_fail=$((js_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.js")
    echo "JavaScript (.js):   ${js_pass}/${js_count} passed (${js_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + js_count))
    TOTAL_PASSED=$((TOTAL_PASSED + js_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + js_fail))
else
    echo "JavaScript (.js):   SKIPPED (node not found)"
fi

# 3. TypeScript (.ts)
if command -v esbuild >/dev/null 2>&1; then
    ts_count=0
    ts_pass=0
    ts_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        ts_count=$((ts_count + 1))
        if esbuild "${file}" >/dev/null 2>&1; then
            ts_pass=$((ts_pass + 1))
        else
            echo "FAIL [TypeScript]: ${rel_path}"
            ts_fail=$((ts_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.ts")
    echo "TypeScript (.ts):   ${ts_pass}/${ts_count} passed (${ts_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + ts_count))
    TOTAL_PASSED=$((TOTAL_PASSED + ts_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + ts_fail))
elif command -v tsc >/dev/null 2>&1; then
    ts_count=0
    ts_pass=0
    ts_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        ts_count=$((ts_count + 1))
        if tsc --noEmit "${file}" >/dev/null 2>&1; then
            ts_pass=$((ts_pass + 1))
        else
            echo "FAIL [TypeScript]: ${rel_path}"
            ts_fail=$((ts_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.ts")
    echo "TypeScript (.ts):   ${ts_pass}/${ts_count} passed (${ts_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + ts_count))
    TOTAL_PASSED=$((TOTAL_PASSED + ts_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + ts_fail))
else
    echo "TypeScript (.ts):   SKIPPED (neither esbuild nor tsc found)"
fi

# 4. Go (.go)
if command -v gofmt >/dev/null 2>&1; then
    go_count=0
    go_pass=0
    go_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        go_count=$((go_count + 1))
        if gofmt -e "${file}" >/dev/null 2>&1; then
            go_pass=$((go_pass + 1))
        else
            echo "FAIL [Go]: ${rel_path}"
            go_fail=$((go_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.go")
    echo "Go (.go):           ${go_pass}/${go_count} passed (${go_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + go_count))
    TOTAL_PASSED=$((TOTAL_PASSED + go_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + go_fail))
else
    echo "Go (.go):           SKIPPED (gofmt not found)"
fi

# 5. C (.c)
if command -v gcc >/dev/null 2>&1; then
    c_count=0
    c_pass=0
    c_fail=0
    while IFS= read -r file; do
        rel_path="${file#"${REPO_ROOT}/"}"
        c_count=$((c_count + 1))
        if gcc -fsyntax-only "${file}" >/dev/null 2>&1; then
            c_pass=$((c_pass + 1))
        else
            echo "FAIL [C]: ${rel_path}"
            c_fail=$((c_fail + 1))
            FAILED_FILES+=("${rel_path}")
        fi
    done < <(find "${FIXTURES_DIR}" -type f -name "*.c")
    echo "C (.c):             ${c_pass}/${c_count} passed (${c_fail} failed)"
    TOTAL_CHECKED=$((TOTAL_CHECKED + c_count))
    TOTAL_PASSED=$((TOTAL_PASSED + c_pass))
    TOTAL_FAILED=$((TOTAL_FAILED + c_fail))
else
    echo "C (.c):             SKIPPED (gcc not found)"
fi

echo "=================================================="
echo "Total Verified:     ${TOTAL_PASSED}/${TOTAL_CHECKED}"
if [[ ${TOTAL_FAILED} -gt 0 ]]; then
    echo "FAILED: ${TOTAL_FAILED} files failed syntax validation"
    for f in "${FAILED_FILES[@]}"; do
        echo "  - $f"
    done
    exit 1
fi

echo "Corpus syntax validation PASSED (100% clean)."
exit 0

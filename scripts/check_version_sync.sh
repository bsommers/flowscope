#!/usr/bin/env bash
# scripts/check_version_sync.sh
# Fails when any hand-maintained version literal disagrees with Cargo.toml.
# Usage: scripts/check_version_sync.sh [expected-tag]   (e.g. v0.4.6; defaults to $GITHUB_REF_NAME on tag builds)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

VERSION="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -n1)"
if [ -z "${VERSION}" ]; then
    echo "error: could not read version from Cargo.toml" >&2
    exit 2
fi
V_RE="${VERSION//./\\.}"

# file|extended regex that must match at least once with the current version
CHECKS=(
    "README.md|badge/version-v${V_RE}-"
    "editors/cursor-vscode/package.json|\"version\": \"${V_RE}\""
    "docs/flowscope-one-pager.md|\\| Version \\| ${V_RE} \\|"
    "docs/BACKLOG.md|\\*\\*Current Release\\*\\*: \`v${V_RE}\`"
    "docs/DISTRIBUTION.md|releases/download/v${V_RE}/flowscope-v${V_RE}-"
    "scripts/install.sh|^FALLBACK_VERSION=\"v${V_RE}\""
    "scripts/install.ps1|^\\\$DefaultVersion = \"v${V_RE}\""
    "assets/flowscope-logo.svg|>v${V_RE} :: "
    "assets/flowscope-banner.svg|>v${V_RE} :: "
)

FAILED=0
for entry in "${CHECKS[@]}"; do
    file="${entry%%|*}"
    pattern="${entry#*|}"
    if ! grep -Eq -- "${pattern}" "${file}"; then
        echo "MISMATCH: ${file} does not reference version ${VERSION} (pattern: ${pattern})"
        FAILED=1
    fi
done

# Cargo.lock: the flowscope package entry must carry the Cargo.toml version.
LOCK_VERSION="$(awk '/^name = "flowscope"$/ {getline; gsub(/version = |"/, ""); print; exit}' Cargo.lock)"
if [ "${LOCK_VERSION}" != "${VERSION}" ]; then
    echo "MISMATCH: Cargo.lock flowscope version is '${LOCK_VERSION}', expected ${VERSION}"
    FAILED=1
fi

# DISTRIBUTION.md must not still advertise any other release in download URLs.
if grep -Eo 'releases/download/v[0-9]+\.[0-9]+\.[0-9]+' docs/DISTRIBUTION.md | grep -Fvx "releases/download/v${VERSION}" >/dev/null; then
    echo "MISMATCH: docs/DISTRIBUTION.md has download URLs for a version other than v${VERSION}"
    FAILED=1
fi

EXPECTED_TAG="${1:-}"
if [ -z "${EXPECTED_TAG}" ] && [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    EXPECTED_TAG="${GITHUB_REF_NAME:-}"
fi
if [ -n "${EXPECTED_TAG}" ] && [ "${EXPECTED_TAG}" != "v${VERSION}" ]; then
    echo "MISMATCH: release tag ${EXPECTED_TAG} does not match Cargo.toml version v${VERSION}"
    FAILED=1
fi

if [ "${FAILED}" -ne 0 ]; then
    echo "Version sync check FAILED for v${VERSION}." >&2
    exit 1
fi
echo "Version sync check passed: all tracked version literals are v${VERSION}."

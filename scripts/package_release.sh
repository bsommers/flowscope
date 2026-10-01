#!/usr/bin/env bash
# Package Flowscope distribution release archive and checksum for current or specified platform.
#
# Usage:
#   ./scripts/package_release.sh                      # Build and package for current platform
#   ./scripts/package_release.sh --tag v0.4.2         # Specify release tag
#   ./scripts/package_release.sh --publish            # Build, package, and upload to GitHub Releases
#   ./scripts/package_release.sh --publish --both     # Publish to both bsommers/flowscope and nonontic/flowscope
#
set -euo pipefail

REPO_ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Default configuration
TAG="$(grep -m1 '^version = ' Cargo.toml | cut -d '"' -f2)"
TAG="v${TAG#v}"
TARGET=""
PUBLISH=false
BOTH_REMOTES=false
OUTPUT_DIR="$REPO_ROOT/dist"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag|-t)
            TAG="$2"
            shift 2
            ;;
        --target)
            TARGET="$2"
            shift 2
            ;;
        --publish|-p)
            PUBLISH=true
            shift
            ;;
        --both|-b)
            PUBLISH=true
            BOTH_REMOTES=true
            shift
            ;;
        --output-dir|-o)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --tag, -t <TAG>          Release tag (default: from Cargo.toml, e.g. v0.4.2)"
            echo "  --target <TARGET>        Rust target triple (default: auto-detected host)"
            echo "  --output-dir, -o <DIR>   Output directory for archives (default: ./dist)"
            echo "  --publish, -p            Upload assets to GitHub release via 'gh'"
            echo "  --both, -b               Upload to both bsommers/flowscope and nonontic/flowscope"
            echo "  --help, -h               Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

# Detect host target if not specified
if [[ -z "$TARGET" ]]; then
    ARCH="$(uname -m)"
    OS="$(uname -s)"
    case "$OS" in
        Linux)
            case "$ARCH" in
                x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
                aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
                *)       TARGET="${ARCH}-unknown-linux-gnu" ;;
            esac
            ;;
        Darwin)
            case "$ARCH" in
                arm64)  TARGET="aarch64-apple-darwin" ;;
                x86_64) TARGET="x86_64-apple-darwin" ;;
                *)      TARGET="${ARCH}-apple-darwin" ;;
            esac
            ;;
        MINGW*|MSYS*|CYGWIN*)
            TARGET="x86_64-pc-windows-msvc"
            ;;
        *)
            echo "Unable to auto-detect target for OS: $OS, ARCH: $ARCH. Specify with --target." >&2
            exit 1
            ;;
    esac
fi

echo "==> Packaging Flowscope Distribution"
echo "    Version / Tag: $TAG"
echo "    Target Triple: $TARGET"
echo "    Output Dir:    $OUTPUT_DIR"
echo

# Build release binary
echo "==> Building release binary for $TARGET..."
if [[ "$TARGET" == *"linux"* && "$(uname -s)" == "Linux" && "$(uname -m)" == *"x86_64"* && "$TARGET" == "x86_64-unknown-linux-gnu" ]] || \
   [[ "$TARGET" == *"darwin"* && "$(uname -s)" == "Darwin" ]]; then
    cargo build --release
    BIN_SRC="target/release/flowscope"
else
    cargo build --release --target "$TARGET"
    BIN_SRC="target/${TARGET}/release/flowscope"
fi

if [[ "$TARGET" == *"windows"* ]]; then
    BIN_NAME="flowscope.exe"
    ARCHIVE_EXT="zip"
else
    BIN_NAME="flowscope"
    ARCHIVE_EXT="tar.gz"
fi

# Prepare staging directory
ARCHIVE_NAME="flowscope-${TAG}-${TARGET}"
STAGE_DIR="$OUTPUT_DIR/${ARCHIVE_NAME}"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR" "$OUTPUT_DIR"

echo "==> Staging distribution files..."
cp "$BIN_SRC" "$STAGE_DIR/${BIN_NAME}"
chmod +x "$STAGE_DIR/${BIN_NAME}"
cp README.md LICENSE "$STAGE_DIR/"
cp -r rules/ "$STAGE_DIR/"

# Package archive
ARCHIVE_FILE="$OUTPUT_DIR/${ARCHIVE_NAME}.${ARCHIVE_EXT}"
CHECKSUM_FILE="${ARCHIVE_FILE}.sha256"

echo "==> Creating archive: $ARCHIVE_FILE..."
if [[ "$ARCHIVE_EXT" == "zip" ]]; then
    (cd "$OUTPUT_DIR" && zip -r "${ARCHIVE_NAME}.zip" "${ARCHIVE_NAME}")
else
    tar -czf "$ARCHIVE_FILE" -C "$OUTPUT_DIR" "${ARCHIVE_NAME}"
fi

# Generate checksum
echo "==> Generating SHA256 checksum..."
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUTPUT_DIR" && sha256sum "${ARCHIVE_NAME}.${ARCHIVE_EXT}" > "${ARCHIVE_NAME}.${ARCHIVE_EXT}.sha256")
elif command -v shasum >/dev/null 2>&1; then
    (cd "$OUTPUT_DIR" && shasum -a 256 "${ARCHIVE_NAME}.${ARCHIVE_EXT}" > "${ARCHIVE_NAME}.${ARCHIVE_EXT}.sha256")
else
    echo "Warning: Neither sha256sum nor shasum found; skipping checksum generation." >&2
fi

# Clean up stage dir
rm -rf "$STAGE_DIR"

echo
echo "✓ Distribution archive created successfully:"
echo "    Archive:  $ARCHIVE_FILE ($(du -h "$ARCHIVE_FILE" | cut -f1))"
if [[ -f "$CHECKSUM_FILE" ]]; then
    echo "    Checksum: $(cat "$CHECKSUM_FILE")"
fi
echo

# Upload / Publish if requested
if [[ "$PUBLISH" == "true" ]]; then
    REPOS=()
    if [[ "$BOTH_REMOTES" == "true" ]]; then
        REPOS=("bsommers/flowscope" "nonontic/flowscope")
    else
        REPOS=("bsommers/flowscope")
    fi

    for repo in "${REPOS[@]}"; do
        echo "==> Publishing release assets to $repo ($TAG)..."
        # Check if release exists
        if gh release view "$TAG" --repo "$repo" >/dev/null 2>&1; then
            echo "    Release $TAG already exists on $repo. Uploading assets..."
            gh release upload "$TAG" "$ARCHIVE_FILE" "$CHECKSUM_FILE" --repo "$repo" --clobber
        else
            echo "    Creating new release $TAG on $repo..."
            NOTES_ARG=()
            if [[ -f "docs/RELEASE_NOTES.md" ]]; then
                NOTES_ARG=(--notes-file "docs/RELEASE_NOTES.md")
            else
                NOTES_ARG=(--generate-notes)
            fi
            gh release create "$TAG" "$ARCHIVE_FILE" "$CHECKSUM_FILE" \
                --repo "$repo" \
                --title "Flowscope $TAG" \
                "${NOTES_ARG[@]}"
        fi
        echo "    ✓ Assets published to https://github.com/$repo/releases/tag/$TAG"
    done
fi

#!/usr/bin/env bash
# Package Flowscope distribution release archives and SHA-256 checksums across Linux, macOS, and Windows.
#
# Usage:
#   ./scripts/package_release.sh                           # Build and package for current host platform
#   ./scripts/package_release.sh --all-targets             # Cross-compile and package all platforms
#   ./scripts/package_release.sh --all-targets --both      # Package all platforms and publish to both GitHub remotes
#
set -euo pipefail

REPO_ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Default configuration
TAG="$(grep -m1 '^version = ' Cargo.toml | cut -d '"' -f2)"
TAG="v${TAG#v}"
TARGET=""
ALL_TARGETS=false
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
        --all-targets|-a)
            ALL_TARGETS=true
            shift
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
            echo "  --tag, -t <TAG>          Release tag (default: from Cargo.toml, e.g. v0.4.4)"
            echo "  --target <TARGET>        Rust target triple (default: auto-detected host)"
            echo "  --all-targets, -a        Build and package all Linux, macOS, and Windows targets"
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

detect_host_target() {
    local arch os
    arch="$(uname -m)"
    os="$(uname -s)"
    case "$os" in
        Linux)
            case "$arch" in
                x86_64)  echo "x86_64-unknown-linux-gnu" ;;
                aarch64) echo "aarch64-unknown-linux-gnu" ;;
                *)       echo "${arch}-unknown-linux-gnu" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64)  echo "aarch64-apple-darwin" ;;
                x86_64) echo "x86_64-apple-darwin" ;;
                *)      echo "${arch}-apple-darwin" ;;
            esac
            ;;
        MINGW*|MSYS*|CYGWIN*)
            echo "x86_64-pc-windows-msvc"
            ;;
        *)
            echo "Unable to auto-detect target for OS: $os, ARCH: $arch. Specify with --target." >&2
            exit 1
            ;;
    esac
}

HOST_TARGET="$(detect_host_target)"

if [[ "$ALL_TARGETS" == "true" ]]; then
    TARGETS=(
        "x86_64-unknown-linux-gnu"
        "x86_64-unknown-linux-musl"
        "aarch64-unknown-linux-gnu"
        "aarch64-unknown-linux-musl"
        "aarch64-apple-darwin"
        "x86_64-apple-darwin"
        "x86_64-pc-windows-gnu"
    )
elif [[ -n "$TARGET" ]]; then
    TARGETS=("$TARGET")
else
    TARGETS=("$HOST_TARGET")
fi

mkdir -p "$OUTPUT_DIR"
ARTIFACTS=()

package_archive_from_binary() {
    local target_triple="$1"
    local bin_src="$2"
    local bin_name archive_ext archive_name stage_dir archive_file checksum_file

    if [[ "$target_triple" == *"windows"* ]]; then
        bin_name="flowscope.exe"
        archive_ext="zip"
    else
        bin_name="flowscope"
        archive_ext="tar.gz"
    fi

    archive_name="flowscope-${TAG}-${target_triple}"
    stage_dir="$OUTPUT_DIR/${archive_name}"
    rm -rf "$stage_dir"
    mkdir -p "$stage_dir"

    cp "$bin_src" "$stage_dir/${bin_name}"
    chmod +x "$stage_dir/${bin_name}"
    cp README.md LICENSE "$stage_dir/"
    cp -r rules/ "$stage_dir/"
    cp scripts/install.sh scripts/install.ps1 "$stage_dir/"

    archive_file="$OUTPUT_DIR/${archive_name}.${archive_ext}"
    checksum_file="${archive_file}.sha256"
    rm -f "$archive_file" "$checksum_file"

    if [[ "$archive_ext" == "zip" ]]; then
        if command -v zip >/dev/null 2>&1; then
            (cd "$OUTPUT_DIR" && zip -qr "${archive_name}.zip" "${archive_name}")
        else
            python3 -m zipfile -c "$archive_file" "$stage_dir"
        fi
    else
        tar -czf "$archive_file" -C "$OUTPUT_DIR" "${archive_name}"
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$OUTPUT_DIR" && sha256sum "${archive_name}.${archive_ext}" > "${archive_name}.${archive_ext}.sha256")
    elif command -v shasum >/dev/null 2>&1; then
        (cd "$OUTPUT_DIR" && shasum -a 256 "${archive_name}.${archive_ext}" > "${archive_name}.${archive_ext}.sha256")
    fi

    rm -rf "$stage_dir"

    echo "✓ Created: $archive_file ($(du -h "$archive_file" | cut -f1))"
    ARTIFACTS+=("$archive_file" "$checksum_file")
}

for target_triple in "${TARGETS[@]}"; do
    echo "==> Building release binary for $target_triple..."
    bin_name="flowscope"
    if [[ "$target_triple" == *"windows"* ]]; then
        bin_name="flowscope.exe"
    fi

    bin_src="target/${target_triple}/release/${bin_name}"
    if [[ "$target_triple" == "$HOST_TARGET" && -f "target/release/${bin_name}" && ! -f "$bin_src" ]]; then
        cargo build --release --target "$target_triple"
    elif [[ ! -f "$bin_src" ]]; then
        if [[ "$target_triple" == "$HOST_TARGET" ]]; then
            cargo build --release --target "$target_triple"
        elif command -v cargo-zigbuild >/dev/null 2>&1; then
            cargo zigbuild --release --target "$target_triple"
        else
            cargo build --release --target "$target_triple"
        fi
    else
        # Rebuild incrementally to ensure binary matches latest source
        if [[ "$target_triple" == "$HOST_TARGET" ]]; then
            cargo build --release --target "$target_triple"
        elif command -v cargo-zigbuild >/dev/null 2>&1; then
            cargo zigbuild --release --target "$target_triple"
        else
            cargo build --release --target "$target_triple"
        fi
    fi

    package_archive_from_binary "$target_triple" "$bin_src"

    # Also emit x86_64-pc-windows-msvc archive alias when packaging x86_64-pc-windows-gnu
    if [[ "$target_triple" == "x86_64-pc-windows-gnu" ]]; then
        package_archive_from_binary "x86_64-pc-windows-msvc" "$bin_src"
    fi
done

# Copy standalone installers to dist/ for direct release attachment
cp -f scripts/install.sh "$OUTPUT_DIR/install.sh"
cp -f scripts/install.ps1 "$OUTPUT_DIR/install.ps1"
ARTIFACTS+=("$OUTPUT_DIR/install.sh" "$OUTPUT_DIR/install.ps1")

if [[ "$PUBLISH" == "true" ]]; then
    if [[ "$BOTH_REMOTES" == "true" ]]; then
        REPOS=("bsommers/flowscope" "nonontic/flowscope")
    else
        REPOS=("bsommers/flowscope")
    fi

    for repo in "${REPOS[@]}"; do
        echo "==> Publishing ${#ARTIFACTS[@]} release assets to $repo ($TAG)..."
        if gh release view "$TAG" --repo "$repo" >/dev/null 2>&1; then
            gh release upload "$TAG" "${ARTIFACTS[@]}" --repo "$repo" --clobber
        else
            NOTES_ARG=()
            if [[ -f "docs/RELEASE_NOTES.md" ]]; then
                NOTES_ARG=(--notes-file "docs/RELEASE_NOTES.md")
            else
                NOTES_ARG=(--generate-notes)
            fi
            gh release create "$TAG" "${ARTIFACTS[@]}" \
                --repo "$repo" \
                --title "Flowscope $TAG" \
                "${NOTES_ARG[@]}"
        fi
        echo "    ✓ Published to https://github.com/$repo/releases/tag/$TAG"
    done
fi

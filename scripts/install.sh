#!/usr/bin/env sh
# Flowscope Universal One-Line Installer
# Usage:
#   curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | sh
#   or:
#   sh scripts/install.sh [--dir <dir>] [--version <tag>]
set -e

REPO_AUTHORITATIVE="bsommers/flowscope"
FALLBACK_VERSION="v0.4.6"  # release-version-check: keep in sync with Cargo.toml
REPO_FALLBACK="nonontic/flowscope"
VERSION=""
INSTALL_DIR=""

# Parse arguments
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir|-d)
            INSTALL_DIR="$2"
            shift 2
            ;;
        --version|-v)
            VERSION="$2"
            shift 2
            ;;
        --help|-h)
            echo "Flowscope Universal Installer"
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --dir, -d <path>      Custom installation directory (default: /usr/local/bin or ~/.local/bin)"
            echo "  --version, -v <tag>   Install specific version tag (default: latest release)"
            echo "  --help, -h            Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

# Detect OS
OS="$(uname -s)"
case "$OS" in
    Linux)  TARGET_OS="unknown-linux-gnu" ;;
    Darwin) TARGET_OS="apple-darwin" ;;
    MSYS*|MINGW*|CYGWIN*) TARGET_OS="pc-windows-msvc" ;;
    *)
        echo "Unsupported operating system: $OS" >&2
        exit 1
        ;;
esac

# Detect Architecture
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)   TARGET_ARCH="x86_64" ;;
    arm64|aarch64)  TARGET_ARCH="aarch64" ;;
    *)
        echo "Unsupported CPU architecture: $ARCH" >&2
        exit 1
        ;;
esac

TARGET_TRIPLE="${TARGET_ARCH}-${TARGET_OS}"

# Resolve default install directory
if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ] 2>/dev/null && [ -w "/usr/local/bin" ]; then
        INSTALL_DIR="/usr/local/bin"
    elif [ -w "/usr/local/bin" ]; then
        INSTALL_DIR="/usr/local/bin"
    else
        INSTALL_DIR="${HOME}/.local/bin"
    fi
fi

mkdir -p "$INSTALL_DIR"

# Resolve version
if [ -z "$VERSION" ]; then
    # Dynamically resolve latest release tag from GitHub API
    LATEST_TAG="$(curl -sSL -H "Accept: application/vnd.github+json" "https://api.github.com/repos/${REPO_AUTHORITATIVE}/releases/latest" 2>/dev/null | grep '"tag_name":' | head -n1 | cut -d '"' -f 4 || true)"
    if [ -n "$LATEST_TAG" ]; then
        VERSION="$LATEST_TAG"
    else
        VERSION="${FALLBACK_VERSION}"
        echo "warning: could not resolve the latest release from the GitHub API; falling back to ${VERSION}" >&2
    fi
fi

case "$VERSION" in
    v*) TAG_NAME="$VERSION" ;;
    *)  TAG_NAME="v$VERSION" ;;
esac

ARCHIVE_NAME="flowscope-${TAG_NAME}-${TARGET_TRIPLE}.tar.gz"
if [ "$TARGET_OS" = "pc-windows-msvc" ]; then
    ARCHIVE_NAME="flowscope-${TAG_NAME}-${TARGET_TRIPLE}.zip"
fi

DOWNLOAD_URL="https://github.com/${REPO_AUTHORITATIVE}/releases/download/${TAG_NAME}/${ARCHIVE_NAME}"

echo "==> Flowscope Installer"
echo "    Version:      $TAG_NAME"
echo "    Platform:     $TARGET_TRIPLE"
echo "    Destination:  $INSTALL_DIR"
echo ""

TEMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'flowscope_install')"
cleanup() {
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT INT TERM

echo "==> Downloading ${ARCHIVE_NAME}..."
DOWNLOADED=false

# 1. Try GitHub CLI if authenticated (handles private repos)
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    if gh release download "$TAG_NAME" --repo "$REPO_AUTHORITATIVE" -p "$ARCHIVE_NAME" --dir "$TEMP_DIR" 2>/dev/null || \
       gh release download "$TAG_NAME" --repo "$REPO_FALLBACK" -p "$ARCHIVE_NAME" --dir "$TEMP_DIR" 2>/dev/null; then
        gh release download "$TAG_NAME" --repo "$REPO_AUTHORITATIVE" -p "${ARCHIVE_NAME}.sha256" --dir "$TEMP_DIR" 2>/dev/null || \
        gh release download "$TAG_NAME" --repo "$REPO_FALLBACK" -p "${ARCHIVE_NAME}.sha256" --dir "$TEMP_DIR" 2>/dev/null || true
        DOWNLOADED=true
    fi
fi

# 2. Try curl
if [ "$DOWNLOADED" = "false" ] && command -v curl >/dev/null 2>&1; then
    TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
    if [ -n "$TOKEN" ]; then
        if curl -fsSL -H "Authorization: token $TOKEN" "$DOWNLOAD_URL" -o "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null || \
           curl -fsSL -H "Authorization: token $TOKEN" "https://github.com/${REPO_FALLBACK}/releases/download/${TAG_NAME}/${ARCHIVE_NAME}" -o "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null; then
            curl -fsSL -H "Authorization: token $TOKEN" "${DOWNLOAD_URL}.sha256" -o "${TEMP_DIR}/${ARCHIVE_NAME}.sha256" 2>/dev/null || true
            DOWNLOADED=true
        fi
    else
        if curl -fsSL "$DOWNLOAD_URL" -o "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null || \
           curl -fsSL "https://github.com/${REPO_FALLBACK}/releases/download/${TAG_NAME}/${ARCHIVE_NAME}" -o "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null; then
            curl -fsSL "${DOWNLOAD_URL}.sha256" -o "${TEMP_DIR}/${ARCHIVE_NAME}.sha256" 2>/dev/null || true
            DOWNLOADED=true
        fi
    fi
fi

# 3. Try wget
if [ "$DOWNLOADED" = "false" ] && command -v wget >/dev/null 2>&1; then
    if wget -q "$DOWNLOAD_URL" -O "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null || \
       wget -q "https://github.com/${REPO_FALLBACK}/releases/download/${TAG_NAME}/${ARCHIVE_NAME}" -O "${TEMP_DIR}/${ARCHIVE_NAME}" 2>/dev/null; then
        wget -q "${DOWNLOAD_URL}.sha256" -O "${TEMP_DIR}/${ARCHIVE_NAME}.sha256" 2>/dev/null || true
        DOWNLOADED=true
    fi
fi

if [ "$DOWNLOADED" = "false" ]; then
    echo "Error: Failed to download ${ARCHIVE_NAME} from GitHub Releases." >&2
    echo "       If the repository is private, ensure 'gh auth login' or GITHUB_TOKEN is configured." >&2
    exit 1
fi

# Verify SHA-256 checksum when present
if [ -f "${TEMP_DIR}/${ARCHIVE_NAME}.sha256" ]; then
    EXPECTED_HASH="$(awk '{print $1}' "${TEMP_DIR}/${ARCHIVE_NAME}.sha256" | tr 'A-F' 'a-f')"
    ACTUAL_HASH=""
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH="$(sha256sum "${TEMP_DIR}/${ARCHIVE_NAME}" | awk '{print $1}' | tr 'A-F' 'a-f')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH="$(shasum -a 256 "${TEMP_DIR}/${ARCHIVE_NAME}" | awk '{print $1}' | tr 'A-F' 'a-f')"
    fi
    if [ -n "$EXPECTED_HASH" ] && [ -n "$ACTUAL_HASH" ]; then
        if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
            echo "Error: SHA-256 checksum mismatch for ${ARCHIVE_NAME}!" >&2
            echo "       Expected: $EXPECTED_HASH" >&2
            echo "       Actual:   $ACTUAL_HASH" >&2
            exit 1
        fi
        echo "==> Verified SHA-256 checksum ($ACTUAL_HASH)"
    fi
fi

echo "==> Extracting archive..."
cd "$TEMP_DIR"
if [ "$TARGET_OS" = "pc-windows-msvc" ]; then
    unzip -q "${ARCHIVE_NAME}"
else
    tar -xzf "${ARCHIVE_NAME}"
fi

EXTRACTED_DIR="flowscope-${TAG_NAME}-${TARGET_TRIPLE}"
if [ ! -d "$EXTRACTED_DIR" ]; then
    EXTRACTED_DIR="."
fi

# Install binary
BINARY_NAME="flowscope"
if [ "$TARGET_OS" = "pc-windows-msvc" ]; then
    BINARY_NAME="flowscope.exe"
fi

if [ -f "${EXTRACTED_DIR}/${BINARY_NAME}" ]; then
    cp "${EXTRACTED_DIR}/${BINARY_NAME}" "${INSTALL_DIR}/${BINARY_NAME}"
    chmod +x "${INSTALL_DIR}/${BINARY_NAME}"
else
    echo "Error: Binary not found in release archive." >&2
    exit 1
fi

echo "✓ Successfully installed ${BINARY_NAME} to ${INSTALL_DIR}/${BINARY_NAME}"
echo ""

# Check PATH
case ":$PATH:" in
    *:"$INSTALL_DIR":*) ;;
    *)
        echo "⚠️  Note: ${INSTALL_DIR} is not in your current PATH."
        echo "   Add it to your shell configuration (e.g. ~/.bashrc or ~/.zshrc):"
        echo "     export PATH=\"${INSTALL_DIR}:\$PATH\""
        echo ""
        ;;
esac

echo "Run 'flowscope --help' to get started!"

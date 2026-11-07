# Flowscope Binary Distribution & Multi-Platform Packaging Guide

**Target Audience**: Maintainers, Release Engineers, and Contributors  
**Release Pipeline**: Dual-Remote (`bsommers/flowscope` and `nonontic/flowscope`)  
**Artifact Format**: Standalone `.tar.gz` (Unix/macOS) / `.zip` (Windows) + SHA256 checksums  

---

## 1. Overview & Distribution Architecture

Flowscope compiles into a single, high-performance static binary with zero external runtime dependencies. All 28 default YAML detection rule packs and the MITRE taxonomy catalog are embedded at compile time (`v0.4.3+`), and distribution archives also bundle the standard `rules/`, `install.sh`, and `install.ps1` files alongside the binary.

### Archive Bundle Structure
```
flowscope-v0.4.6-<TARGET_TRIPLE>/
├── flowscope              # (or flowscope.exe on Windows) Executable binary
├── install.sh             # Unix / macOS one-line installer
├── install.ps1            # Windows PowerShell installer
├── README.md              # Project documentation and quickstart
├── LICENSE                # Apache 2.0 license
└── rules/                 # Bundled detection rules & taxonomy mappings
    ├── python/            # Python AST and framework rules
    ├── javascript/        # JS/TS Express, Fastify, Next.js rules
    ├── go/                # Go net/http, Gin, Fiber, Echo rules
    ├── invariants/        # Policy & cryptographic invariants
    └── mappings/          # MITRE ATT&CK, CAPEC, ATLAS taxonomy maps
```

---

## 2. Quickstart: One-Command Packaging (`package_release.sh`)

Flowscope includes a self-contained helper script [`scripts/package_release.sh`](../scripts/package_release.sh) that builds optimized release binaries (for the current host or across all 8 target platforms via `cargo-zigbuild`), packages the bundles, generates SHA256 checksums, and optionally uploads all 18 assets to GitHub Releases.

### Build and Package for Current Platform
```bash
./scripts/package_release.sh
```
This produces:
- `dist/flowscope-v0.4.6-<TARGET_TRIPLE>.tar.gz`
- `dist/flowscope-v0.4.6-<TARGET_TRIPLE>.tar.gz.sha256`

### Cross-Compile, Package All 8 Targets, and Publish to Both Remotes
```bash
# Builds Linux (x86_64/aarch64 gnu & musl), macOS (aarch64/x86_64), and Windows (x86_64)
# and publishes to both bsommers/flowscope and nonontic/flowscope
./scripts/package_release.sh --all-targets --both
```

---

## 3. Platform-Specific Build & Packaging Instructions

### A. macOS (Apple Silicon M1/M2/M3/M4 & Intel)

When working on a macOS machine:

#### 1. Apple Silicon (`aarch64-apple-darwin`)
```bash
# Build optimized release binary
cargo build --release --target aarch64-apple-darwin

# Package release bundle
./scripts/package_release.sh --target aarch64-apple-darwin

# Publish to both GitHub remotes
./scripts/package_release.sh --target aarch64-apple-darwin --publish --both
```

#### 2. Intel Mac (`x86_64-apple-darwin`)
```bash
# Cross-compile from Apple Silicon or native build on Intel Mac
rustup target add x86_64-apple-darwin
cargo build --release --target x86_64-apple-darwin

# Package release bundle
./scripts/package_release.sh --target x86_64-apple-darwin

# Publish to both GitHub remotes
./scripts/package_release.sh --target x86_64-apple-darwin --publish --both
```

#### 3. Creating a Universal macOS Binary (Optional)
To provide a single macOS binary supporting both Apple Silicon and Intel:
```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

mkdir -p dist/universal
lipo -create -output dist/universal/flowscope \
  target/aarch64-apple-darwin/release/flowscope \
  target/x86_64-apple-darwin/release/flowscope

# Verify multi-architecture Mach-O header
lipo -info dist/universal/flowscope
# Expected: Architectures in the fat file: dist/universal/flowscope are: x86_64 arm64
```

---

### B. Linux (`x86_64` & `aarch64`)

#### 1. Standard Linux GNU (`x86_64-unknown-linux-gnu`)
```bash
cargo build --release
./scripts/package_release.sh --target x86_64-unknown-linux-gnu --publish --both
```

#### 2. Fully Static Musl (`x86_64-unknown-linux-musl`)
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
./scripts/package_release.sh --target x86_64-unknown-linux-musl --publish --both
```

#### 3. ARM64 Linux (`aarch64-unknown-linux-gnu`)
```bash
# Native on ARM Linux or via cross-rs:
cross build --release --target aarch64-unknown-linux-gnu
./scripts/package_release.sh --target aarch64-unknown-linux-gnu --publish --both
```

---

### C. Windows (`x86_64-pc-windows-msvc`)

```powershell
# In PowerShell / Command Prompt on Windows:
cargo build --release

$TAG = "v0.4.2"
$TARGET = "x86_64-pc-windows-msvc"
$ARCHIVE = "flowscope-$TAG-$TARGET"

New-Item -ItemType Directory -Force -Path "dist\$ARCHIVE\rules"
Copy-Item "target\release\flowscope.exe" "dist\$ARCHIVE\"
Copy-Item "README.md", "LICENSE" "dist\$ARCHIVE\"
Copy-Item -Recurse "rules\*" "dist\$ARCHIVE\rules\"

Compress-Archive -Path "dist\$ARCHIVE" -DestinationPath "dist\$ARCHIVE.zip"
Get-FileHash -Algorithm SHA256 "dist\$ARCHIVE.zip" | Select-Object -ExpandProperty Hash > "dist\$ARCHIVE.zip.sha256"

# Publish using gh CLI
gh release upload $TAG "dist\$ARCHIVE.zip" "dist\$ARCHIVE.zip.sha256" --repo bsommers/flowscope --clobber
gh release upload $TAG "dist\$ARCHIVE.zip" "dist\$ARCHIVE.zip.sha256" --repo nonontic/flowscope --clobber
```

---

## 4. Manual `gh` Release Creation & Asset Management

Before tagging, confirm every tracked version literal matches `Cargo.toml` (the `release.yml` `version-sync` job runs the same check and blocks the build on a mismatch):

```bash
bash scripts/check_version_sync.sh "$TAG"   # e.g. TAG=v0.4.7; omit the argument to skip the tag check
```

If uploading manually without the script:

```bash
TAG="v0.4.2"

# 1. Create or ensure GitHub Release exists on authoritative repo
gh release create "$TAG" \
  --repo bsommers/flowscope \
  --title "Flowscope $TAG" \
  --notes-file docs/RELEASE_NOTES.md

# 2. Upload asset archives to authoritative repo
gh release upload "$TAG" dist/flowscope-*.tar.gz* dist/flowscope-*.zip* \
  --repo bsommers/flowscope \
  --clobber

# 3. Create or mirror release on organization repo
gh release create "$TAG" \
  --repo nonontic/flowscope \
  --title "Flowscope $TAG" \
  --notes-file docs/RELEASE_NOTES.md

# 4. Upload asset archives to organization repo
gh release upload "$TAG" dist/flowscope-*.tar.gz* dist/flowscope-*.zip* \
  --repo nonontic/flowscope \
  --clobber
```

---

## 5. End-User Installation Instructions

Once published, users without Rust or Cargo can download, verify SHA-256 checksums, and install Flowscope in a single command:

### Linux & macOS Universal Installer (`scripts/install.sh`)
```bash
curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | sh
```

### Windows PowerShell Universal Installer (`scripts/install.ps1`)
```powershell
irm https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.ps1 | iex
```

### Direct Archive Extraction (Linux / macOS)
```bash
# Example for Linux x86_64
curl -sSL https://github.com/bsommers/flowscope/releases/download/v0.4.6/flowscope-v0.4.6-x86_64-unknown-linux-gnu.tar.gz | tar -xz
sudo mv flowscope-v0.4.6-x86_64-unknown-linux-gnu/flowscope /usr/local/bin/
```

### macOS Apple Silicon Direct Extract
```bash
curl -sSL https://github.com/bsommers/flowscope/releases/download/v0.4.6/flowscope-v0.4.6-aarch64-apple-darwin.tar.gz | tar -xz
sudo mv flowscope-v0.4.6-aarch64-apple-darwin/flowscope /usr/local/bin/
```

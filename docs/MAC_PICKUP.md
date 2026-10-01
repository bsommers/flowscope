# Flowscope Mac Pickup & Distribution Release Guide

This document contains step-by-step instructions to resume work on macOS, build the native Apple Silicon / Intel binaries, package the distribution tarballs, and publish them to both GitHub releases.

---

## 1. Quick Sync on Mac

Clone or update the repository on your Mac:

```bash
cd flowscope
./scripts/sync_repo.sh
```

---

## 2. Prerequisites on Mac

Ensure Rust and the GitHub CLI are installed and authenticated:

```bash
# Verify Rust toolchain
rustc --version
cargo --version

# Verify GitHub CLI authentication (must have write access to bsommers/flowscope & nonontic/flowscope)
gh auth status
```

---

## 3. One-Command Build, Package & Publish

Run [`scripts/package_release.sh`](../scripts/package_release.sh) with `--publish --both`. It auto-detects your Mac architecture (`aarch64-apple-darwin` for M1/M2/M3/M4 or `x86_64-apple-darwin` for Intel), compiles an optimized release binary, bundles `rules/`, computes SHA256 checksums, and uploads the assets to both GitHub releases (`v0.4.2`):

```bash
./scripts/package_release.sh --publish --both
```

### Explicit Target Builds (Optional)

```bash
# Apple Silicon (M1/M2/M3/M4)
./scripts/package_release.sh --target aarch64-apple-darwin --publish --both

# Intel Mac
./scripts/package_release.sh --target x86_64-apple-darwin --publish --both
```

---

## 4. Building Universal macOS Binary (Optional)

To bundle both Apple Silicon (`arm64`) and Intel (`x86_64`) into a single universal binary using `lipo`:

```bash
# 1. Install both targets
rustup target add aarch64-apple-darwin x86_64-apple-darwin

# 2. Build release binaries for both architectures
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

# 3. Create universal Mach-O binary
mkdir -p dist/flowscope-v0.4.2-universal-apple-darwin/rules
lipo -create -output dist/flowscope-v0.4.2-universal-apple-darwin/flowscope \
  target/aarch64-apple-darwin/release/flowscope \
  target/x86_64-apple-darwin/release/flowscope

# Verify multi-architecture header
lipo -info dist/flowscope-v0.4.2-universal-apple-darwin/flowscope

# 4. Package universal bundle
cp README.md LICENSE dist/flowscope-v0.4.2-universal-apple-darwin/
cp -r rules/ dist/flowscope-v0.4.2-universal-apple-darwin/
tar -czf dist/flowscope-v0.4.2-universal-apple-darwin.tar.gz -C dist flowscope-v0.4.2-universal-apple-darwin
shasum -a 256 dist/flowscope-v0.4.2-universal-apple-darwin.tar.gz > dist/flowscope-v0.4.2-universal-apple-darwin.tar.gz.sha256

# 5. Upload universal archive to both GitHub releases
gh release upload v0.4.2 dist/flowscope-v0.4.2-universal-apple-darwin.tar.gz* --repo bsommers/flowscope --clobber
gh release upload v0.4.2 dist/flowscope-v0.4.2-universal-apple-darwin.tar.gz* --repo nonontic/flowscope --clobber
```

---

## 5. Verification on Mac

Verify that the published release assets are live and accessible on both remotes:

```bash
# Check authoritative repo assets
gh release view v0.4.2 --repo bsommers/flowscope

# Check organization repo assets
gh release view v0.4.2 --repo nonontic/flowscope

# Test one-line installer locally
sh scripts/install.sh --dir /tmp/test-flowscope
/tmp/test-flowscope/flowscope --version
rm -rf /tmp/test-flowscope
```

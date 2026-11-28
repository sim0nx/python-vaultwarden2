#!/bin/sh
# Install a pinned uv release from GitHub, verified against a pinned SHA-256 (no third-party actions).
# Usage: install-uv.sh <bin-dir>. To update uv, change both values below (hash: the release's .sha256 file).
set -eu

UV_VERSION="0.13.10"
UV_SHA256="bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c"
TARGET="x86_64-unknown-linux-gnu"
BIN_DIR="${1:?usage: install-uv.sh <bin-dir>}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/uv.tar.gz" "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${TARGET}.tar.gz"
echo "${UV_SHA256}  $tmp/uv.tar.gz" | sha256sum -c -
tar -xzf "$tmp/uv.tar.gz" -C "$tmp"
mkdir -p "$BIN_DIR"
install -m 0755 "$tmp/uv-${TARGET}/uv" "$tmp/uv-${TARGET}/uvx" "$BIN_DIR/"
if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$BIN_DIR" >> "$GITHUB_PATH"
fi
"$BIN_DIR/uv" --version

#!/bin/sh
# Build the Windows binary and wrap it in an NSIS installer.
# Needs: rustup with the x86_64-pc-windows-gnu target, mingw-w64, nsis.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/tools/loovx"

# Cross std comes from rustup locally; on CI the toolchain already has the target.
if command -v rustup >/dev/null 2>&1; then
  rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
fi
: "${CARGO:=cargo}"
$CARGO build --release --target x86_64-pc-windows-gnu --offline

mkdir -p "$root/dist"
cd "$root/installer"
makensis loovx.nsi
echo "installer written to dist/"

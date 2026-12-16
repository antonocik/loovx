#!/bin/sh
# Build both Windows binaries and wrap them in an NSIS installer.
# Needs: rustup with the x86_64-pc-windows-gnu target, mingw-w64, nsis.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)

if command -v rustup >/dev/null 2>&1; then
  rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
fi
: "${CARGO:=cargo}"

for crate in loovx loovguard; do
  cd "$root/tools/$crate"
  $CARGO build --release --target x86_64-pc-windows-gnu --offline
  if command -v x86_64-w64-mingw32-strip >/dev/null 2>&1; then
    x86_64-w64-mingw32-strip "target/x86_64-pc-windows-gnu/release/$crate.exe"
  fi
  mkdir -p "$root/dist"
  cp "target/x86_64-pc-windows-gnu/release/$crate.exe" "$root/dist/"
done

mkdir -p "$root/dist"
cd "$root/installer"
makensis loovtools.nsi
echo "installer written to dist/"

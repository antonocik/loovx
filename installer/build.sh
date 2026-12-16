#!/bin/sh
# Build both Windows binaries plus the Vigil bundle, then pack the installer.
# Needs: rustup with the x86_64-pc-windows-gnu target, mingw-w64, nsis, wine (for Vigil).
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

vigil_exe="$root/dist/vigil-build/dist/Vigil/Vigil.exe"
if [ ! -f "$vigil_exe" ] && [ -z "${VIGIL_SKIP:-}" ]; then
  echo "Vigil bundle missing, building it with Wine (installer/build-vigil-wine.sh)"
  sh "$root/installer/build-vigil-wine.sh"
fi

cd "$root/installer"
if [ -f "$vigil_exe" ]; then
  makensis -DVIGIL_BUNDLE loovtools.nsi
else
  echo "building a tools-only setup: no frozen Vigil bundle" >&2
  makensis loovtools.nsi
fi
echo "installer written to dist/"

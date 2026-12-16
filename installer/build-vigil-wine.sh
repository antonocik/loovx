#!/bin/sh
# Build the Windows Vigil bundle (dist/vigil-build/dist/Vigil) from Linux.
#
# PyInstaller cannot cross-compile, so we run a portable Windows CPython under
# Wine: WinPython ships a full interpreter including tkinter, which the official
# embeddable zip does not have. One build, then makensis packs it into the setup.
#
# Needs: wine, 7z, curl, python3. Result: dist/vigil-build/dist/Vigil/Vigil.exe
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cache=${VIGIL_CACHE:-$root/dist/.cache}
build=${VIGIL_BUILD_DIR:-$root/dist/vigil-build}
export WINEPREFIX=${WINEPREFIX:-$HOME/.wine-vigil}
export WINEDEBUG=${WINEDEBUG:--all}

mkdir -p "$cache" "$build"

if [ ! -x "$cache/wp/python/python.exe" ]; then
  echo "fetching WinPython"
  url=$(curl -fsSL "https://api.github.com/repos/winpython/winpython/releases" |
    python3 -c 'import json,sys
for release in json.load(sys.stdin):
    for asset in release["assets"]:
        if asset["name"].startswith("WinPython64-") and asset["name"].endswith("dot.exe"):
            print(asset["browser_download_url"]); raise SystemExit')
  [ -n "$url" ] || { echo "cannot find a WinPython release" >&2; exit 1; }
  echo "using $url"
  curl -fsSL -o "$cache/winpython.exe" "$url"
  7z x -y -o"$cache/wp-tmp" "$cache/winpython.exe" >/dev/null
  mv "$cache"/wp-tmp/WPy*/python "$cache/wp"
fi

py="$cache/wp/python/python.exe"
wineboot -i >/dev/null 2>&1 || true
wine "$py" -c "import tkinter" 2>/dev/null || {
  echo "this WinPython build has no tkinter, the GUI cannot be frozen" >&2
  exit 1
}

echo "installing build dependencies inside the prefix"
wine "$py" -m pip install --disable-pip-version-check --no-warn-script-location \
  -r "$root/antivirus_app/requirements.txt" pyinstaller >/dev/null

echo "freezing Vigil"
cd "$root/antivirus_app"
wine "$py" -m PyInstaller --noconfirm --clean --windowed --name Vigil \
  --icon "$root/antivirus_app/assets/vigil.ico" \
  --paths "$root/antivirus_app" \
  --add-data "$root/antivirus_app/data;data" \
  --collect-all customtkinter --collect-all yara \
  --distpath "$build/dist" --workpath "$build/work" --specpath "$build" \
  "$root/antivirus_app/main.py"

echo "bundle written to $build/dist/Vigil"

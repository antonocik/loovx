# loovtools

Two dependency-free Rust tools for Windows, built from the same tree.

- **loovx** — reader for `.loov` virus-definition databases: decrypt, walk every
  table, list entries and names, look values up, diff two revisions.
- **loovguard** — signature scanner with an encrypted quarantine and a folder
  watcher; rules are plain text you write yourself.
- **Vigil** — the same idea as a desktop application: CustomTkinter console,
  three detection layers (SHA-256, heuristics, YARA), encrypted quarantine,
  real-time monitoring, process monitor and scan history in SQLite. See
  [antivirus_app](antivirus_app/README.md).

`loovx` first, because the rest of this page is about it; `loovguard` has its own
[README](tools/loovguard/README.md).

```
$ loovx verify database.loov
records             30630
record classes      2:29189 3:1441
offsets_a           30630
...
trailing stage      count 2978 (2978 + 2978 values)
consumed            0x60567
data area           3389992 byte(s): 7465/847498 4-byte groups lead with 0x00 (0.9%)
```

## Commands

| Command | Purpose |
|---|---|
| `header <file>` | print the 32-byte header |
| `verify <file> [--strict]` | decrypt, parse every table, report coverage |
| `entries <file> [--limit N]` | list the primary record table |
| `names <file> [--min-len N]` | list NUL-delimited printable names |
| `lookup <file> <term>` | find a numeric value in the tables, or a substring in records |
| `diff <old> <new>` | added and removed records, names and hash entries |
| `dump <file> [--out PATH]` | write the decrypted database |

Every command except `dump` accepts `--json`, so results can be diffed and piped.
`verify` reports how many bytes the recovered loader does not walk instead of assuming
full coverage; `--strict` turns that into a failure.

## Install on Windows

Grab `loovtools-setup-0.2.0.exe` from the releases page and run it. It installs both
tools to `Program Files\loovtools`, offers a starter rules file at
`%PROGRAMDATA%\loovguard\rules.lg`, optionally adds the directory to the system
PATH, and registers an uninstaller. The same release carries standalone `loovx.exe`
and `loovguard.exe` plus a `SHA256SUMS.txt` if you would rather copy files.

Everything comes out of `sh installer/build.sh`: MinGW cross-compiles both binaries
and `makensis` wraps them with `installer/loovtools.nsi`, so the Windows build is
reproducible from source on Linux.

## loovguard in one paragraph

```
$ loovguard rules init
wrote C:\ProgramData\loovguard\rules.lg
$ loovguard scan %USERPROFILE%\Downloads --quarantine
INFECTED ...\eicar.com  rule EICAR.Test.File  size 68  sha256 275a021b...  quarantined a9f3c1
scanned 214 file(s), 18300442 byte(s), 3 skipped, 1 finding(s)
```

`scan` exits 1 on a finding; `watch` keeps sweeping the drop folders; quarantine
entries are encrypted at rest and restore byte for byte. It is a userspace scanner —
no kernel filter driver — so read [its limits](tools/loovguard/README.md#what-this-is-not)
before trusting it with anything.

## Layout

- `tools/loovx` — the crate: `loov` (container), `writer` (serialiser), `json`.
- `spec/loov.md` — the format, precisely; `spec/loov.ksy` — a Kaitai reference.
- `web/playground.html` — the same parser in one HTML file; drop a database and it is
  read in the tab, nothing is uploaded.
- `analysis/` — notes and a script that summarises the compiled decision forest found in
  the engine helper DLL.
- `tools/loovguard` — the scanner: `sha256`, `rules`, `scan`, `quarantine`, `watch`.
- `installer/` — the NSIS script and the build script for the Windows package.
- `antivirus_app/` — the Python desktop antivirus (engine, SQLite, CustomTkinter UI).

## Build

```bash
cd tools/loovx && cargo test && cargo build --release      # 13 tests
cd tools/loovguard && cargo test && cargo build --release  # 20 tests
```

`rustc`/`cargo` 1.85 and no third-party crates, so `--offline` works.

## Licence

MIT, see `LICENSE`.

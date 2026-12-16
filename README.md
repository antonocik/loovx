# loovx

A dependency-free Rust reader for `.loov` virus-definition databases: decrypt, walk
every table, list entries and names, look values up, and diff two database revisions.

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

Grab `loovx-setup-0.1.0.exe` from the releases page and run it. It installs to
`Program Files\loovx`, optionally adds that directory to the system PATH, and
registers an uninstaller. The same release carries a standalone `loovx.exe` and a
`SHA256SUMS.txt` if you would rather copy one file.

Both come out of `sh installer/build.sh`: MinGW cross-compiles the binary and
`makensis` wraps it with `installer/loovx.nsi`, so the Windows build is
reproducible from source on Linux.

## Layout

- `tools/loovx` — the crate: `loov` (container), `writer` (serialiser), `json`.
- `spec/loov.md` — the format, precisely; `spec/loov.ksy` — a Kaitai reference.
- `web/playground.html` — the same parser in one HTML file; drop a database and it is
  read in the tab, nothing is uploaded.
- `analysis/` — notes and a script that summarises the compiled decision forest found in
  the engine helper DLL.

## Build

```bash
cd tools/loovx
cargo test            # 13 tests: format, round trip, robustness
cargo build --release
```

`rustc`/`cargo` 1.85 and no third-party crates, so `--offline` works.

## Licence

MIT, see `LICENSE`.

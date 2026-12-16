# Project memory

## Layout

`antivirus_app` — Python desktop antivirus (CustomTkinter + SQLite + YARA),
29 engine tests plus 2 GUI smoke tests, `python main.py` or `--scan PATH`.

`tools/loovguard` — scanner, encrypted quarantine and folder watcher (Windows
build shipped). Userspace only: no kernel filter driver, no signature feed.

`tools/loovx` — dependency-free Rust crate. Library modules `loov` (container and
cipher), `writer` (serialiser) and `json` (renderer); the `loovx` binary exposes
`header`, `verify`, `entries`, `names`, `lookup`, `diff` and `dump`, all but `dump`
taking `--json`. Format notes live in `spec/`, the browser port in `web/`, and model
notes in `analysis/`.

## Build and test

```bash
cd tools/loovx
cargo test
cargo build --release --offline
```

`rustc`/`cargo` 1.85 come from the distribution packages, not rustup, and the crate has
no dependencies, so `--offline` always works.

## Conventions

- Stay faithful to the format as recovered: when a table is not walked, `verify` must
  report the uncovered bytes instead of assuming full coverage.
- No third-party crates; the CLI has to build offline.
- Keep `cargo fmt` and `cargo clippy -- -D warnings` clean: CI fails on both.
- Sample databases are proprietary, so they never get committed — neither do decrypted
  blobs, unpacked payloads or analysis evidence.

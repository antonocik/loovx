# Project memory

## Layout

`tools/loovx` — dependency-free Rust CLI (binary `loovx`) that decrypts and parses
`.loov` definition databases: `header`, `verify [--strict]`, `entries`, `names`, `dump`.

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
- Sample databases are proprietary, so they never get committed — neither do decrypted
  blobs, unpacked payloads or analysis evidence.

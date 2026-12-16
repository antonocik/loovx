# loovx

A dependency-free Rust reader for `.loov` virus-definition databases: header dump,
full table walk with coverage reporting, record listing and decryption.

- `tools/loovx` — Rust CLI (no dependencies) that decrypts and parses `.loov`:
  `header`, `verify`, `entries`, `names`, `dump`.

Nothing here executes or ships the binaries it was developed against.

## Build

```bash
cd tools/loovx
cargo test
cargo build --release
./target/release/loovx verify /path/to/database.loov
```

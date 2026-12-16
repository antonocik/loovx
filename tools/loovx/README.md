# loovx

Reader and writer for `.loov` definition databases. The cipher and table order come
from the loader routine in the engine DLL that ships with the client; `spec/loov.md`
documents the result.

No external crates, so it builds offline.

```bash
cargo test
cargo build --release
```

## Commands

```
loovx header  <file> [--json]                 header fields and cipher key
loovx verify  <file> [--strict] [--json]      parse every table, report coverage
loovx entries <file> [--limit N] [--json]     primary record table
loovx names   <file> [--min-len N] [--json]   NUL-delimited printable names
loovx lookup  <file> (--term T | <term>) [--json]
                                              value in tables, or substring in records
loovx diff    <old> <new> [--json]            added/removed records, names, hashes
loovx dump    <file> [--out PATH]             decrypted database
```

`verify --strict` exits non-zero when the parsed tables do not cover the whole file.

## As a library

```rust
use loovx::loov;

let mut data = std::fs::read("database.loov")?;
loov::decrypt(&mut data)?;
let db = loov::parse(&data)?;
println!("{} records, tables end at 0x{:x}", db.records.len(), db.consumed);
```

`loovx::writer::serialize` rebuilds a database from a parsed one, which is what the
round-trip test asserts.

## Format notes

- Body from offset `0x20` is XOR-obfuscated with keystream byte `(i & 0xFF) ^ key`,
  `key = file length & 0xFF`, or `0xF1` when that is zero.
- Header: big-endian `u16` counts at `0x05 … 0x13`, five more at `0x15 … 0x1D`.
- A record is `<bytes > 0x08><delimiter byte ≤ 0x08>`; the delimiter doubles as the
  record class, so text needs no length prefix.
- Table order: records, two `records`-length dword arrays, two dword arrays, the label
  set, two string tables, hash records (`name`, class, 24-bit value, 32-byte digest),
  length-prefixed blobs, one dword array, five tail arrays, then an optional stage
  (24-bit count plus two dword arrays of that length).

On the sample database the tables end at `0x60567` of 3,784,591 bytes. The remaining
3.39 MB is a data area the loader does not walk: mostly numeric data, only 0.9% of its
4-byte groups lead with `0x00`, and the few printable runs are coincidence matches.
`verify` reports those bytes rather than pretending to parse them.

## Tests

13 tests: cipher round trip, delimiter-based record scan, synthetic full-layout parse,
truncation reporting, writer round trip, and a robustness suite that feeds truncated and
mutated buffers to the parser.

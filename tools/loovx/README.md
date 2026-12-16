# loovx

Reader for `.loov` virus-definition databases. Rust port of the throwaway Python
probes used during the REA analysis; the cipher and table order come from
`FUN_10001600` in the engine DLL (see `docs/loov-engine-analysis.md`).

No external crates, so it builds offline.

```bash
cargo build --release
cargo test
```

## Usage

```
loovx header  <file>                 print the 32-byte header
loovx verify  <file> [--strict]      decrypt, parse every table, report coverage
loovx entries <file> [--limit N]     list the primary record table
loovx names   <file> [--min-len N]   list NUL-delimited printable names
loovx dump    <file> [--out PATH]    write the decrypted database
```

`verify --strict` exits non-zero when the parsed tables do not cover the whole file.

## Format notes

- Body from offset `0x20` is XOR-obfuscated with keystream byte `(i & 0xFF) ^ key`,
  where `key = file length & 0xFF`, or `0xF1` when that is zero.
- Header: big-endian `u16` counts at `0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x11, 0x13`
  plus five more at `0x15 … 0x1D`.
- A record is `<bytes > 0x08><delimiter byte ≤ 0x08>`; the delimiter doubles as the
  record class, so text needs no length prefix.
- Order after the record table: two `records`-length `u32` arrays, two `u32` arrays,
  the label set, two string tables, the hash records (`name`, class, 24-bit value,
  32-byte digest), length-prefixed blobs, one `records`-length `u32` array, and the
  five tail arrays.

After the five tail arrays the loader reads one more stage: a 24-bit count followed by
two dword arrays of that length. `loovx` parses it when it fits.

On the sample database the tables and that stage end at `0x60567`; the remaining
3.39 MB is a data area the recovered loader does not walk. It is not a string pool: no
4 KB block there is text-heavy, most 4-byte groups carry a 24-bit value, and the few
printable runs are coincidence matches. `verify` reports the remainder instead of
failing, unless `--strict` is given.

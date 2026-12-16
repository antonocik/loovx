# `.loov` container format

Recovered from the engine DLL that loads the file. Describes the format after the
body is decrypted; `loovx` and `web/playground.html` implement it.

## Cipher

```
key = file_length & 0xFF          # 0xF1 when that is zero
for i in 0x20 .. file_length:     # header stays readable
    byte[i] ^= (i & 0xFF) ^ key
```

The transform is its own inverse, so the same routine encrypts and decrypts.

## Header (32 bytes, big-endian `u16`)

| Offset | Field |
|---|---|
| `0x00` | magic `loov!` |
| `0x05` | record count |
| `0x07` | array A count |
| `0x09` | array B count |
| `0x0B` | label count |
| `0x0D` | string-table count (used twice) |
| `0x0F` | hash-record count |
| `0x11` | blob count |
| `0x13` | index count |
| `0x15`, `0x17`, `0x19`, `0x1B`, `0x1D` | five tail-array counts |

## Body (from `0x20`, in this order)

1. `record_count` records.
2. `record_count` × `u32`.
3. `record_count` × `u32`.
4. `array_a_count` × `u32`.
5. `array_b_count` × `u32`.
6. `label_count` records.
7. `string_table_count` records, twice.
8. `hash_count` hash records: `name record`, 3-byte big-endian value, 32-byte digest.
9. `blob_count` blobs: `u8` length, then that many bytes.
10. `index_count` × `u32`.
11. Five `u32` arrays sized by the tail counts.
12. Optional stage: 3-byte big-endian count, then `count` × `u32`, then `count` × `u32`.

Anything after step 12 is a data area that the loader recovered here does not walk.

## Record encoding

A record is `<bytes greater than 0x08>` followed by one byte `<= 0x08`. That trailing
byte doubles as the record class, so text needs no length prefix. A decoder must scan
for the first byte `<= 0x08`; a record that runs to the end of the buffer is a
truncation error.

Records appear with class `0` (labels and hash names), `1` (label-set split marker),
`2` and `3` (the two entry classes).

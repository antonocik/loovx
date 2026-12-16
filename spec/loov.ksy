# Reference description of the container, minus the cipher and the record tables.
#
# The cipher has to be undone first: key = file_length & 0xFF (0xF1 when zero),
# byte[i] ^= (i & 0xFF) ^ key for i >= 0x20.
#
# Not compiled against kaitai-struct-compiler here. Record tables use a delimiter
# rule (first byte <= 0x08 ends the record and encodes its class) which the
# format language only approximates, hence the `record` type below.
meta:
  id: loov
  title: .loov definition database (decrypted body)
  endian: be
seq:
  - id: magic
    contents: "loov!"
  - id: pad
    size: 1
  - id: record_count
    type: u2
  - id: array_a_count
    type: u2
  - id: array_b_count
    type: u2
  - id: label_count
    type: u2
  - id: string_table_count
    type: u2
  - id: hash_count
    type: u2
  - id: blob_count
    type: u2
  - id: index_count
    type: u2
  - id: tail_counts
    type: u2
    repeat: expr
    repeat-expr: 5
  - id: trailing_pad
    size: 1
  - id: records
    type: record
    repeat: expr
    repeat-expr: record_count
  - id: offsets_a
    type: u4
    repeat: expr
    repeat-expr: record_count
  - id: offsets_b
    type: u4
    repeat: expr
    repeat-expr: record_count
  - id: array_a
    type: u4
    repeat: expr
    repeat-expr: array_a_count
  - id: array_b
    type: u4
    repeat: expr
    repeat-expr: array_b_count
  - id: labels
    type: record
    repeat: expr
    repeat-expr: label_count
  - id: strings_a
    type: record
    repeat: expr
    repeat-expr: string_table_count
  - id: strings_b
    type: record
    repeat: expr
    repeat-expr: string_table_count
  - id: hashes
    type: hash_record
    repeat: expr
    repeat-expr: hash_count
  - id: blobs
    type: blob
    repeat: expr
    repeat-expr: blob_count
  - id: index
    type: u4
    repeat: expr
    repeat-expr: index_count
  - id: tails
    type: u4
    repeat: expr
    repeat-expr: tail_counts[_index]
types:
  record:
    seq:
      - id: chars
        type: u1
        repeat: until
        repeat-until: _ <= 0x08
    instances:
      text:
        value: chars.slice(0, chars.size - 1)
      class:
        value: chars.last
  hash_record:
    seq:
      - id: name
        type: record
      - id: value
        size: 3
      - id: digest
        size: 32
  blob:
    seq:
      - id: length
        type: u1
      - id: body
        size: length

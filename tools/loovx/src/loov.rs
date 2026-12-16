//! Reader for `.loov` virus-definition databases.
//!
//! Layout recovered from `FUN_10001600` in the engine DLL (see
//! `docs/loov-engine-analysis.md`): a 32-byte header of big-endian counts followed by
//! tables, where every byte from offset `0x20` on is XOR-obfuscated with a
//! keystream derived from the file length.

use std::fmt;

pub const MAGIC: &[u8; 5] = b"loov!";
pub const BODY_START: usize = 0x20;

/// A byte at or below this value terminates a record and encodes its class,
/// which is why the strings need no length prefix.
const RECORD_DELIMITER_MAX: u8 = 0x08;
const HASH_VALUE_LEN: usize = 3;
const HASH_DIGEST_LEN: usize = 32;
const TAIL_ARRAYS: usize = 5;

#[derive(Debug)]
pub enum Error {
    Truncated { offset: usize, needed: usize },
    BadMagic([u8; 5]),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated { offset, needed } => write!(
                f,
                "truncated database: need {needed} byte(s) at offset 0x{offset:x}"
            ),
            Error::BadMagic(bytes) => {
                let lossy = String::from_utf8_lossy(bytes);
                write!(f, "not a .loov database: magic is {lossy:?}")
            }
            Error::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub records: u16,
    pub array_a: u16,
    pub array_b: u16,
    pub labels: u16,
    pub string_table: u16,
    pub hash_records: u16,
    pub blobs: u16,
    pub index: u16,
    pub tail: [u16; TAIL_ARRAYS],
}

impl Header {
    pub fn parse(data: &[u8]) -> Result<Header> {
        if data.len() < BODY_START {
            return Err(Error::Truncated {
                offset: 0,
                needed: BODY_START,
            });
        }
        if &data[..MAGIC.len()] != MAGIC {
            let mut found = [0u8; 5];
            found.copy_from_slice(&data[..MAGIC.len()]);
            return Err(Error::BadMagic(found));
        }
        let be16 = |offset: usize| u16::from_be_bytes([data[offset], data[offset + 1]]);
        Ok(Header {
            records: be16(0x05),
            array_a: be16(0x07),
            array_b: be16(0x09),
            labels: be16(0x0b),
            string_table: be16(0x0d),
            hash_records: be16(0x0f),
            blobs: be16(0x11),
            index: be16(0x13),
            tail: [
                be16(0x15),
                be16(0x17),
                be16(0x19),
                be16(0x1b),
                be16(0x1d),
            ],
        })
    }
}

/// XOR key byte for a database of `len` bytes; a zero low byte is replaced by
/// `0xF1` so the keystream is never all-zero at the start of the body.
pub fn keystream_key(len: usize) -> u8 {
    match (len & 0xff) as u8 {
        0 => 0xf1,
        key => key,
    }
}

/// Decrypts the body in place. Applying it twice restores the original bytes.
pub fn decrypt(data: &mut [u8]) -> Result<()> {
    Header::parse(data)?;
    let key = keystream_key(data.len());
    for (offset, byte) in data[BODY_START..].iter_mut().enumerate() {
        *byte ^= ((BODY_START + offset) & 0xff) as u8 ^ key;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub text: &'a [u8],
    pub class: u8,
}

impl Record<'_> {
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(self.text).into_owned()
    }
}

/// Trailing stage the loader reads after the tail arrays: a 24-bit count and two
/// dword arrays of that length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extra {
    pub count: u32,
    pub values_a: Vec<u32>,
    pub values_b: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct HashRecord<'a> {
    pub text: &'a [u8],
    pub class: u8,
    pub value: u32,
    pub digest: &'a [u8],
}

impl HashRecord<'_> {
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(self.text).into_owned()
    }
}

#[derive(Debug)]
pub struct Database<'a> {
    pub header: Header,
    pub records: Vec<Record<'a>>,
    /// Two parallel tables of one dword per record, read straight after the
    /// record table; values index into the string area.
    pub offsets_a: Vec<u32>,
    pub offsets_b: Vec<u32>,
    pub array_a: Vec<u32>,
    pub array_b: Vec<u32>,
    pub labels: Vec<Record<'a>>,
    /// Index of the first label whose class byte is 1, splitting the label set.
    pub labels_split: Option<usize>,
    pub strings: [Vec<Record<'a>>; 2],
    pub hashes: Vec<HashRecord<'a>>,
    pub blobs: Vec<&'a [u8]>,
    pub index: Vec<u32>,
    pub tail: Vec<Vec<u32>>,
    /// Optional trailing stage; `None` when the file ends at the tail arrays or
    /// when the stage does not fit.
    pub extra: Option<Extra>,
    /// Offset of the first byte after the last parsed table.
    pub consumed: usize,
}

pub fn parse(data: &[u8]) -> Result<Database<'_>> {
    let header = Header::parse(data)?;
    let mut cursor = Cursor::new(data);

    let records = cursor.records(header.records)?;
    let offsets_a = cursor.dwords(header.records)?;
    let offsets_b = cursor.dwords(header.records)?;
    let array_a = cursor.dwords(header.array_a)?;
    let array_b = cursor.dwords(header.array_b)?;
    let labels = cursor.records(header.labels)?;
    let labels_split = labels.iter().position(|label| label.class == 1);
    let strings = [
        cursor.records(header.string_table)?,
        cursor.records(header.string_table)?,
    ];
    let hashes = cursor.hashes(header.hash_records)?;
    let blobs = cursor.blobs(header.blobs)?;
    let index = cursor.dwords(header.index)?;
    let tail = header
        .tail
        .iter()
        .map(|&count| cursor.dwords(count))
        .collect::<Result<Vec<_>>>()?;
    let extra = cursor.extra()?;

    Ok(Database {
        header,
        records,
        offsets_a,
        offsets_b,
        array_a,
        array_b,
        labels,
        labels_split,
        strings,
        hashes,
        blobs,
        index,
        tail,
        extra,
        consumed: cursor.pos,
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Cursor {
            data,
            pos: BODY_START,
        }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(count).ok_or(Error::Truncated {
            offset: self.pos,
            needed: count,
        })?;
        if end > self.data.len() {
            return Err(Error::Truncated {
                offset: self.pos,
                needed: count,
            });
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn dword(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn dwords(&mut self, count: u16) -> Result<Vec<u32>> {
        (0..count).map(|_| self.dword()).collect()
    }

    fn record(&mut self) -> Result<Record<'a>> {
        let start = self.pos;
        let mut end = start;
        loop {
            let byte = *self.data.get(end).ok_or(Error::Truncated {
                offset: end,
                needed: 1,
            })?;
            if byte <= RECORD_DELIMITER_MAX {
                self.pos = end + 1;
                return Ok(Record {
                    text: &self.data[start..end],
                    class: byte,
                });
            }
            end += 1;
        }
    }

    fn records(&mut self, count: u16) -> Result<Vec<Record<'a>>> {
        (0..count).map(|_| self.record()).collect()
    }

    fn hashes(&mut self, count: u16) -> Result<Vec<HashRecord<'a>>> {
        (0..count)
            .map(|_| {
                let record = self.record()?;
                let value = self.take(HASH_VALUE_LEN)?;
                let digest = self.take(HASH_DIGEST_LEN)?;
                Ok(HashRecord {
                    text: record.text,
                    class: record.class,
                    value: u32::from_be_bytes([0, value[0], value[1], value[2]]),
                    digest,
                })
            })
            .collect()
    }

    fn extra(&mut self) -> Result<Option<Extra>> {
        let start = self.pos;
        if self.data.len() < start + 4 {
            return Ok(None);
        }
        let count = u32::from_be_bytes([0, self.data[start], self.data[start + 1], self.data[start + 2]]);
        let needed = 3 + count as usize * 8;
        if self.data.len() < start + needed {
            return Ok(None);
        }
        let first = start + 3;
        let second = first + count as usize * 4;
        let mut values_a = Vec::with_capacity(count as usize);
        let mut values_b = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let a = &self.data[first + i * 4..first + i * 4 + 4];
            let b = &self.data[second + i * 4..second + i * 4 + 4];
            values_a.push(u32::from_be_bytes([a[0], a[1], a[2], a[3]]));
            values_b.push(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        }
        self.pos = start + needed;
        Ok(Some(Extra {
            count,
            values_a,
            values_b,
        }))
    }

    fn blobs(&mut self, count: u16) -> Result<Vec<&'a [u8]>> {
        (0..count)
            .map(|_| {
                let len = self.take(1)?[0] as usize;
                self.take(len)
            })
            .collect()
    }
}

/// NUL-delimited printable tokens, as used by the database's string area.
pub fn name_tokens(data: &[u8], min_len: usize) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut run = 0usize;
    for (i, &byte) in data.iter().enumerate() {
        if byte.is_ascii_graphic() || byte == b' ' {
            if run == 0 {
                start = i;
            }
            run += 1;
        } else {
            if run >= min_len && byte == 0 && start > 0 && data[start - 1] == 0 {
                tokens.push(&data[start..start + run]);
            }
            run = 0;
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(counts: &[u16]) -> Vec<u8> {
        let mut header = vec![0u8; BODY_START];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        for (i, &count) in counts.iter().enumerate() {
            let offset = 0x05 + i * 2;
            header[offset..offset + 2].copy_from_slice(&count.to_be_bytes());
        }
        header
    }

    #[test]
    fn zero_low_byte_falls_back_to_f1() {
        assert_eq!(keystream_key(0x400), 0xf1);
        assert_eq!(keystream_key(0x3bf8f), 0x8f);
    }

    #[test]
    fn decrypt_is_its_own_inverse() {
        let mut data = header_bytes(&[2]);
        data.extend_from_slice(b"KV\x02FV\x03");
        let original = data.clone();

        decrypt(&mut data).unwrap();
        assert_ne!(data, original, "body must change");

        decrypt(&mut data).unwrap();
        assert_eq!(data, original);
    }

    #[test]
    fn decrypt_rejects_foreign_magic() {
        let mut data = header_bytes(&[0]);
        data[..5].copy_from_slice(b"loov?");
        assert!(matches!(decrypt(&mut data), Err(Error::BadMagic(_))));
    }

    #[test]
    fn records_are_delimited_by_low_class_bytes() {
        // `parse` expects the decrypted body, so the fixture is plaintext.
        let mut data = header_bytes(&[2]);
        data.extend_from_slice(b"KV\x02MultiName.exe\x03");
        data.extend_from_slice(&[0u8; 8]); // offsets_a
        data.extend_from_slice(&[0u8; 8]); // offsets_b

        let db = parse(&data).unwrap();
        assert_eq!(db.records.len(), 2);
        assert_eq!(db.records[0].text, b"KV");
        assert_eq!(db.records[0].class, 2);
        assert_eq!(db.records[1].text, b"MultiName.exe");
        assert_eq!(db.records[1].class, 3);
        assert_eq!(db.consumed, data.len());
    }

    #[test]
    fn full_layout_consumes_every_table() {
        // records=1, array_a=0, array_b=0, labels=1, strings=1, hashes=1, blobs=1,
        // index=1, tail=[1, 0, 0, 0, 0]
        let mut data = header_bytes(&[1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0]);
        data.extend_from_slice(b"A\x01"); // record
        data.extend_from_slice(&7u32.to_be_bytes()); // offsets_a
        data.extend_from_slice(&9u32.to_be_bytes()); // offsets_b
        data.extend_from_slice(b"L\x01"); // label, class 1
        data.extend_from_slice(b"S1\x00"); // string table 1
        data.extend_from_slice(b"S2\x00"); // string table 2
        data.extend_from_slice(b"H"); // hash record name
        data.extend_from_slice(&[0x02]);
        data.extend_from_slice(&[0xab, 0xcd, 0xef]); // 24-bit value
        data.extend_from_slice(&[0x11; HASH_DIGEST_LEN]);
        data.extend_from_slice(&[3]); // blob length
        data.extend_from_slice(b"xyz");
        data.extend_from_slice(&31u32.to_be_bytes()); // index
        data.extend_from_slice(&41u32.to_be_bytes()); // tail[0]

        let db = parse(&data).unwrap();
        assert_eq!(db.records.len(), 1);
        assert_eq!(db.offsets_a, vec![7]);
        assert_eq!(db.offsets_b, vec![9]);
        assert_eq!(db.labels.len(), 1);
        assert_eq!(db.labels_split, Some(0));
        assert_eq!(db.strings[0][0].text, b"S1");
        assert_eq!(db.strings[1][0].text, b"S2");
        assert_eq!(db.hashes[0].text, b"H");
        assert_eq!(db.hashes[0].value, 0xabcdef);
        assert_eq!(db.hashes[0].digest.len(), HASH_DIGEST_LEN);
        assert_eq!(db.blobs, vec![&b"xyz"[..]]);
        assert_eq!(db.index, vec![31]);
        assert_eq!(db.tail[0], vec![41]);
        assert_eq!(db.extra, None);
        assert_eq!(db.consumed, data.len());
    }

    #[test]
    fn trailing_stage_is_read_after_the_tail_arrays() {
        // records=1, labels=0, strings=0, hashes=0, blobs=0, index=0, tail=[0..]
        let mut data = header_bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        data.extend_from_slice(b"A\x01");
        data.extend_from_slice(&5u32.to_be_bytes()); // offsets_a
        data.extend_from_slice(&6u32.to_be_bytes()); // offsets_b
        data.extend_from_slice(&[0x00, 0x00, 0x02]); // 24-bit count = 2
        data.extend_from_slice(&11u32.to_be_bytes());
        data.extend_from_slice(&12u32.to_be_bytes());
        data.extend_from_slice(&21u32.to_be_bytes());
        data.extend_from_slice(&22u32.to_be_bytes());

        let db = parse(&data).unwrap();
        let extra = db.extra.expect("stage present");
        assert_eq!(extra.count, 2);
        assert_eq!(extra.values_a, vec![11, 12]);
        assert_eq!(extra.values_b, vec![21, 22]);
        assert_eq!(db.consumed, data.len());
    }

    #[test]
    fn truncation_is_reported_with_an_offset() {
        // A record runs to the end of the buffer without a delimiter.
        let mut data = header_bytes(&[1]);
        data.extend_from_slice(b"KV");
        match parse(&data) {
            Err(Error::Truncated { offset, .. }) => assert_eq!(offset, data.len()),
            other => panic!("expected truncation error, got {other:?}"),
        }
    }

    #[test]
    fn name_tokens_need_nul_on_both_sides() {
        let data = b"\x00FakeFiles.BAT\x00KV\x00";
        assert_eq!(name_tokens(data, 4), vec![&b"FakeFiles.BAT"[..]]);
    }
}

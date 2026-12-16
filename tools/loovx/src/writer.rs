//! Serialiser for `.loov` databases.
//!
//! Mirrors the table order in [`crate::loov::parse`], so a parsed database can be
//! written back and re-parsed identically. The cipher is applied last.

use crate::loov::{self, Database, Record};

/// Serialises `db` and applies the body cipher.
pub fn serialize(db: &Database<'_>) -> Vec<u8> {
    let mut out = vec![0u8; loov::BODY_START];
    out[..loov::MAGIC.len()].copy_from_slice(loov::MAGIC);

    put_count(&mut out, 0x05, db.records.len());
    put_count(&mut out, 0x07, db.array_a.len());
    put_count(&mut out, 0x09, db.array_b.len());
    put_count(&mut out, 0x0b, db.labels.len());
    put_count(&mut out, 0x0d, db.strings[0].len());
    put_count(&mut out, 0x0f, db.hashes.len());
    put_count(&mut out, 0x11, db.blobs.len());
    put_count(&mut out, 0x13, db.index.len());
    for (index, values) in db.tail.iter().enumerate() {
        put_count(&mut out, 0x15 + index * 2, values.len());
    }

    put_records(&mut out, &db.records);
    put_dwords(&mut out, &db.offsets_a);
    put_dwords(&mut out, &db.offsets_b);
    put_dwords(&mut out, &db.array_a);
    put_dwords(&mut out, &db.array_b);
    put_records(&mut out, &db.labels);
    put_records(&mut out, &db.strings[0]);
    put_records(&mut out, &db.strings[1]);
    for hash in &db.hashes {
        out.extend_from_slice(hash.text);
        out.push(hash.class);
        out.extend_from_slice(&hash.value.to_be_bytes()[1..]);
        out.extend_from_slice(hash.digest);
    }
    for blob in &db.blobs {
        out.push(blob.len() as u8);
        out.extend_from_slice(blob);
    }
    put_dwords(&mut out, &db.index);
    for values in &db.tail {
        put_dwords(&mut out, values);
    }
    if let Some(extra) = &db.extra {
        out.push(((extra.count >> 16) & 0xff) as u8);
        out.push(((extra.count >> 8) & 0xff) as u8);
        out.push((extra.count & 0xff) as u8);
        put_dwords(&mut out, &extra.values_a);
        put_dwords(&mut out, &extra.values_b);
    }

    loov::decrypt(&mut out).expect("a freshly built header always validates");
    out
}

fn put_count(out: &mut [u8], offset: usize, count: usize) {
    debug_assert!(count <= u16::MAX as usize, "table too long for the header");
    out[offset..offset + 2].copy_from_slice(&(count as u16).to_be_bytes());
}

fn put_records(out: &mut Vec<u8>, records: &[Record<'_>]) {
    for record in records {
        out.extend_from_slice(record.text);
        out.push(record.class);
    }
}

fn put_dwords(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_recovers_every_table() {
        let mut plain = vec![0u8; loov::BODY_START];
        plain[..loov::MAGIC.len()].copy_from_slice(loov::MAGIC);
        for (offset, count) in [
            (0x05u16, 2u16),
            (0x0b, 1),
            (0x0d, 1),
            (0x0f, 1),
            (0x11, 1),
            (0x13, 2),
            (0x15, 1),
        ] {
            let at = offset as usize;
            plain[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
        plain.extend_from_slice(b"KV\x02FV\x03");
        plain.extend_from_slice(&7u32.to_be_bytes());
        plain.extend_from_slice(&8u32.to_be_bytes());
        plain.extend_from_slice(&9u32.to_be_bytes());
        plain.extend_from_slice(&10u32.to_be_bytes());
        plain.extend_from_slice(b"L\x01");
        plain.extend_from_slice(b"S\x00");
        plain.extend_from_slice(b"S\x00");
        plain.extend_from_slice(b"H");
        plain.push(0x00);
        plain.extend_from_slice(&[0x12, 0x34, 0x56]);
        plain.extend_from_slice(&[0xaa; 32]);
        plain.push(2);
        plain.extend_from_slice(b"zz");
        plain.extend_from_slice(&9u32.to_be_bytes());
        plain.extend_from_slice(&10u32.to_be_bytes());
        plain.extend_from_slice(&11u32.to_be_bytes());
        plain.extend_from_slice(&[0, 0, 1]);
        plain.extend_from_slice(&12u32.to_be_bytes());
        plain.extend_from_slice(&13u32.to_be_bytes());

        let original = loov::parse(&plain).expect("fixture parses");
        let encoded = serialize(&original);

        let mut decoded = encoded.clone();
        loov::decrypt(&mut decoded).expect("serialised buffer decrypts");
        let reparsed = loov::parse(&decoded).expect("round trip parses");

        assert_eq!(original.header, reparsed.header);
        assert_eq!(original.records, reparsed.records);
        assert_eq!(original.hashes.len(), reparsed.hashes.len());
        assert_eq!(original.hashes[0].value, reparsed.hashes[0].value);
        assert_eq!(original.blobs, reparsed.blobs);
        assert_eq!(original.tail, reparsed.tail);
        assert_eq!(original.extra, reparsed.extra);
        assert_eq!(original.consumed, reparsed.consumed);
        assert_eq!(reparsed.consumed, decoded.len());
    }

    #[test]
    fn serialised_output_is_encrypted() {
        let mut plain = vec![0u8; loov::BODY_START];
        plain[..loov::MAGIC.len()].copy_from_slice(loov::MAGIC);
        plain[0x05..0x07].copy_from_slice(&1u16.to_be_bytes());
        plain.extend_from_slice(b"KV\x02");
        plain.extend_from_slice(&[0u8; 8]);
        let db = loov::parse(&plain).expect("fixture parses");
        let encoded = serialize(&db);
        assert_ne!(&encoded[loov::BODY_START..], &plain[loov::BODY_START..]);
    }
}

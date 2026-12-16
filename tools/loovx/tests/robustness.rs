//! The parser must survive hostile input: truncated, corrupted and randomised
//! databases have to return an error instead of panicking.

use loovx::loov::{self, BODY_START};
use loovx::writer;

fn sample() -> Vec<u8> {
    let mut plain = vec![0u8; BODY_START];
    plain[..loov::MAGIC.len()].copy_from_slice(loov::MAGIC);
    for (index, count) in [2u16, 0, 0, 1, 1, 1, 1, 2, 1].iter().enumerate() {
        let offset = 0x05 + index * 2;
        plain[offset..offset + 2].copy_from_slice(&count.to_be_bytes());
    }
    plain.extend_from_slice(b"KV\x02FV\x03");
    for value in [7u32, 8, 9, 10] {
        plain.extend_from_slice(&value.to_be_bytes());
    }
    plain.extend_from_slice(b"L\x01S\x00S\x00H\x00");
    plain.extend_from_slice(&[0x12, 0x34, 0x56]);
    plain.extend_from_slice(&[0xaa; 32]);
    plain.push(2);
    plain.extend_from_slice(b"zz");
    plain.extend_from_slice(&11u32.to_be_bytes());
    plain.extend_from_slice(&12u32.to_be_bytes());
    plain.extend_from_slice(&13u32.to_be_bytes());
    plain.extend_from_slice(&[0, 0, 1]);
    plain.extend_from_slice(&14u32.to_be_bytes());
    plain.extend_from_slice(&15u32.to_be_bytes());
    let db = loov::parse(&plain).expect("sample parses");
    writer::serialize(&db)
}

fn decrypt(mut data: Vec<u8>) -> Vec<u8> {
    loov::decrypt(&mut data).expect("sample decrypts");
    data
}

#[test]
fn sample_round_trips() {
    let data = decrypt(sample());
    let db = loov::parse(&data).expect("round trip parses");
    assert_eq!(db.records.len(), 2);
    assert_eq!(db.consumed, data.len());
}

#[test]
fn truncation_never_panics() {
    let data = decrypt(sample());
    for length in 0..data.len() {
        let _ = loov::parse(&data[..length]);
    }
}

#[test]
fn corrupted_bodies_never_panic() {
    let base = decrypt(sample());
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..2000 {
        let mut data = base.clone();
        for _ in 0..8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let index = (state as usize) % data.len();
            data[index] ^= (state >> 32) as u8;
        }
        let _ = loov::parse(&data);
    }
}

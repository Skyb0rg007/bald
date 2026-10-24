use bald_codeview_types::{hash_value, record_crc};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("crc-256");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let (mode, length) = case.split_once('-').unwrap();
    let length: usize = length.parse().unwrap();
    let records: Vec<_> = (0..64u64)
        .map(|i| {
            let mut seed = i + 1;
            let mut bytes: Vec<_> = (0..length)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect();
            if mode == "hash" {
                bytes[..2].copy_from_slice(&((length - 2) as u16).to_le_bytes());
                bytes[2..4].copy_from_slice(&0x1201u16.to_le_bytes());
                bytes[4..8].copy_from_slice(&((length - 8) as u32 / 4).to_le_bytes()); // LF_ARGLIST uses record CRC.
            }
            bytes
        })
        .collect();
    let hash = |bytes: &[u8]| {
        if mode == "hash" {
            hash_value(bytes).unwrap()
        } else {
            record_crc(bytes)
        }
    };
    let fingerprint = records
        .iter()
        .fold(0u64, |h, r| h.wrapping_mul(31).wrapping_add(hash(r) as u64));
    let start = Instant::now();
    let mut result = 0u32;
    for _ in 0..iterations {
        for bytes in &records {
            result = result.wrapping_add(black_box(hash(black_box(bytes))));
        }
    }
    black_box(result);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":64,\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

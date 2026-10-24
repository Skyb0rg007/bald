//! Binding decode and cleanup; wire construction and fingerprinting are untimed.
use bald_cache_codec::Cursor;
use bald_pe_incr_names::dynamic::read_names;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut bytes = (count as u64).to_le_bytes().to_vec();
    let mut seed = 0x9e3779b97f4a7c15u64;
    for i in 0..count {
        let mut key = i as u128;
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let kind = if shape == "defined" {
            0
        } else {
            (i % 4) as u64
        };
        let mut tag = kind;
        if kind == 0 {
            tag |= (seed & 0xffff_ffff) << 8;
        }
        if kind != 3 && i % 2 == 1 {
            tag |= 16;
        }
        let bad = match shape {
            "first" => i == 0,
            "middle" => i == count / 2,
            "last" => i + 1 == count,
            _ => false,
        };
        if bad {
            tag |= 0x80;
        }
        if shape == "duplicate" && i + 1 == count && i != 0 {
            key -= 1;
        }
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&seed.to_le_bytes());
    }
    if shape == "truncated" && count != 0 {
        bytes.pop();
    }
    if shape == "oversized" {
        bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    }
    let mut cursor = Cursor::new(&bytes);
    let result = read_names(&mut cursor);
    let valid = result.is_some();
    let remaining = cursor.remaining_len();
    let fingerprint = result.as_ref().map_or(0, |rows| {
        rows.iter()
            .fold(0u128, |h, r| h.wrapping_mul(31).wrapping_add(r.key))
    });
    drop(result);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut cursor = Cursor::new(black_box(&bytes));
        black_box(read_names(&mut cursor));
        black_box(cursor.remaining_len());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint},\"valid\":{valid},\"remaining\":{remaining}}}",
        start.elapsed().as_nanos()
    );
}

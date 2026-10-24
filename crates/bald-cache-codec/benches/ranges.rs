use bald_cache_codec::{Cursor, write_u64};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("random-4096");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let mut bytes = Vec::new();
    write_u64(&mut bytes, count as u64);
    let mut seed = 0x9e3779b97f4a7c15u64;
    let limit = if shape == "max" {
        usize::MAX
    } else {
        count * 32 + 16
    };
    for i in 0..count {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let start = match shape {
            "random" => (seed as usize % limit) / 2,
            "max" => usize::MAX,
            _ => i * 32,
        };
        let mut end = if shape == "max" { start } else { start + 16 };
        if (shape == "first" && i == 0)
            || (shape == "middle" && i == count / 2)
            || (shape == "last" && i + 1 == count)
        {
            end = limit + 1;
        }
        write_u64(&mut bytes, start as u64);
        write_u64(&mut bytes, end as u64);
    }
    if shape == "truncated" {
        bytes.pop();
    }
    if shape == "oversized" {
        bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    }
    let run = || {
        let mut cursor = Cursor::new(black_box(&bytes));
        let out = cursor.ranges(black_box(limit));
        black_box(cursor.remaining_len());
        out
    };
    let mut cursor = Cursor::new(&bytes);
    let out = cursor.ranges(limit);
    let remaining = cursor.remaining_len();
    let valid = out.is_some();
    let fingerprint = out.iter().flatten().fold(0u64, |h, &(a, b)| {
        h.wrapping_mul(31)
            .wrapping_add(a as u64)
            .wrapping_mul(31)
            .wrapping_add(b as u64)
    });
    drop(out);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"valid\":{valid},\"remaining\":{remaining},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

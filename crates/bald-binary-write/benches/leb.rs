use bald_binary_write::{write_sleb128, write_uleb128};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("umixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(500);
    let signed = case.starts_with('s');
    let growing = case.ends_with("grow");
    let fixed_width: Option<usize> = case[1..].parse().ok();
    let mut random = 0x123456789abcdef0u64;
    let values: Vec<_> = (0..4096)
        .map(|i| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let width = fixed_width.unwrap_or(i % 10 + 1);
            assert!((1..=10).contains(&width));
            if signed {
                let bits = (7 * width - 1).min(63);
                let mut magnitude = random & ((1u64 << bits) - 1);
                if width != 1 {
                    magnitude |= 1 << (7 * (width - 1) - 1);
                }
                if random >> 63 == 0 {
                    magnitude
                } else {
                    !magnitude
                }
            } else if width == 10 {
                random | (1 << 63)
            } else {
                let mut value = random & ((1u64 << (7 * width)) - 1);
                if width != 1 {
                    value |= 1 << (7 * (width - 1));
                }
                value
            }
        })
        .collect();
    let append = |out: &mut Vec<u8>| {
        for &value in &values {
            if signed {
                write_sleb128(out, black_box(value as i64));
            } else {
                write_uleb128(out, black_box(value));
            }
        }
    };
    let mut out = Vec::with_capacity(values.len() * 10);
    append(&mut out);
    let bytes = out.len();
    let fingerprint = out.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        if growing {
            let mut fresh = Vec::new();
            append(&mut fresh);
            black_box(fresh);
        } else {
            out.clear();
            append(&mut out);
            black_box(&out);
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"values\":4096,\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

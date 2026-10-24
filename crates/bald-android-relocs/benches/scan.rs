//! APS2 finalization scan, excluding fixture construction and fingerprinting.
use bald_android_relocs::encoded_len;
use bald_binary_write::write_sleb128;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let count = match case {
        "empty" => 0,
        "single" => 1,
        _ => 65536,
    };
    let mut bytes = b"APS2".to_vec();
    for value in [count, 0, count, 8] {
        write_sleb128(&mut bytes, value);
    }
    for i in 0..count {
        let fields = match case {
            "short" | "single" => [8, 8, 0],
            "rel32" => [8, ((i % 257) << 8) | 8, i * 16],
            "rel64" => [8, ((i % 257) << 32) | 8, i * 16],
            "wide" => [i64::MIN, i64::MAX, i64::MIN],
            "mixed" => {
                let values = [0, 64, 8192, 1 << 28, 1 << 49, 1 << 56, i64::MIN];
                std::array::from_fn(|j| values[(i as usize + j) % values.len()])
            }
            _ => unreachable!("unknown case"),
        };
        for value in fields {
            write_sleb128(&mut bytes, value);
        }
    }
    let expected = bytes.len();
    bytes.resize(expected + 4096, 0); // Output reservations include zero padding.
    assert_eq!(encoded_len(&bytes, true).unwrap(), expected);
    let fingerprint = bytes.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(encoded_len(black_box(&bytes), true).unwrap());
    }
    println!(
        "{{\"ns\":{},\"bytes\":{expected},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

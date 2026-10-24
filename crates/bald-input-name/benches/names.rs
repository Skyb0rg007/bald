mod distributions;

use bald_input_name::{NH_KEY_WORDS, NameHashContext, c_str_hash2, name_bytes_hash, name_confirm};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let lengths = match case {
        "llvm" => distributions::LLVM.to_vec(),
        "rust" => distributions::RUST.to_vec(),
        _ => vec![case.parse::<usize>().unwrap(); 256],
    };
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    let mut state = 0x123456789abcdef0u64;
    for &len in &lengths {
        offsets.push(u32::try_from(data.len()).unwrap());
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state % 255 + 1) as u8);
        }
        data.push(0);
    }
    let context = NameHashContext::default();
    let words: [u64; NH_KEY_WORDS] =
        std::array::from_fn(|i| (i as u64).wrapping_mul(0xd6e8feb86659fd93).wrapping_add(37));
    assert!(context.install(&words));
    let keys = context.keys();
    let mut fingerprint = 0u64;
    for (&offset, &len) in offsets.iter().zip(&lengths) {
        let (name, route, confirm) = c_str_hash2(keys, &data, offset);
        assert_eq!(name.len(), len);
        assert_eq!(route, name_bytes_hash(name));
        assert_eq!(confirm, name_confirm(keys, name));
        fingerprint = fingerprint.wrapping_mul(31).wrapping_add(route ^ confirm);
    }
    let start = Instant::now();
    for _ in 0..iterations {
        let mut checksum = 0u64;
        for &offset in &offsets {
            let (name, route, confirm) = c_str_hash2(keys, black_box(&data), black_box(offset));
            checksum = checksum.wrapping_add(route ^ confirm ^ name.len() as u64);
        }
        black_box(checksum);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":256,\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

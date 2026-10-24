//! GNU hash batches; construction and reference checks are outside the timer.
use bald_args_elf::HashStyle;
use bald_layout_dyn_common::dynamic_symbol_hashes;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("both-64");
    let (mode, shape) = case.split_once('-').unwrap();
    let style = match mode {
        "both" => HashStyle::Both,
        "gnu" => HashStyle::Gnu,
        "sysv" => HashStyle::Sysv,
        _ => panic!("unknown mode"),
    };
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let names: Vec<Vec<u8>> = if let Ok(length) = shape.parse::<usize>() {
        (0..4096)
            .map(|i| {
                (0..length)
                    .map(|j| ((i * 73 + j * 19) % 256) as u8)
                    .collect()
            })
            .collect()
    } else {
        let bytes =
            std::fs::read(format!("target/component-dyn-hash-2026-10-24/{shape}.bin")).unwrap();
        let mut rest = bytes.as_slice();
        let mut out = Vec::new();
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            out.push(rest[4..4 + len].to_vec());
            rest = &rest[4 + len..];
        }
        out
    };
    let mut fingerprint = 0u64;
    for name in &names {
        let expected = name.iter().fold(5381u32, |h, &b| {
            h.wrapping_mul(33).wrapping_add(u32::from(b))
        });
        let mut elf = 0u32;
        for &b in name {
            elf = (elf << 4).wrapping_add(u32::from(b));
            let high = elf & 0xf000_0000;
            elf ^= high >> 24;
            elf &= !high;
        }
        let expected = match style {
            HashStyle::Both => (elf, expected),
            HashStyle::Sysv => (elf, 0),
            HashStyle::Gnu => (0, expected),
        };
        let actual = dynamic_symbol_hashes(name, style);
        assert_eq!(actual, expected);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add((u64::from(actual.0) << 32) | u64::from(actual.1));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        for name in &names {
            black_box(dynamic_symbol_hashes(black_box(name), style));
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":{},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        names.len(),
        names.iter().map(Vec::len).sum::<usize>()
    );
}

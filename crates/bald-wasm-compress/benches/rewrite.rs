//! Input construction and output fingerprints are outside the timer.
use bald_wasm_compress::compress::{Edit, rewrite};
use bald_wasm_object::object::Reloc;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(200);
    let count = if case == "single" { 1 } else { 4096 };
    let mut input = Vec::new();
    let mut relocs = Vec::new();
    let mut edits: Vec<Edit> = Vec::new();
    for i in 0..count {
        if case == "reindex" {
            input.push(0x10);
            let at = input.len();
            input.push((i % 128) as u8);
            edits.push((at, at + 1, vec![(i % 128) as u8 ^ 1]));
            continue;
        }
        let kind = match case {
            "u32" => 0,
            "i32" | "growth" => 4,
            "u64" | "unchanged" => 14,
            "i64" | "single" => 15,
            "mixed" => [0, 4, 14, 15][i % 4],
            _ => panic!("unknown case"),
        };
        let prefix = input.len();
        input.push(0x41);
        if case == "growth" && i % 8 == 0 {
            edits.push((prefix, prefix + 1, vec![0x80, 1]));
        }
        let reloc = Reloc {
            kind,
            offset: input.len(),
            index: 0,
            addend: 0,
        };
        let value = if case == "unchanged" {
            u64::MAX
        } else {
            match i % 8 {
                0 => 0,
                1 => 63,
                2 => 64,
                3 => 16384,
                4 => u64::from(u32::MAX),
                5 => 1 << 31,
                6 => {
                    if reloc.width() == 10 {
                        1 << 48
                    } else {
                        127
                    }
                }
                _ => {
                    if reloc.width() == 10 {
                        u64::MAX
                    } else {
                        1 << 28
                    }
                }
            }
        };
        input.resize(input.len() + reloc.width(), 0);
        reloc
            .write_value(&mut input[reloc.offset..], value)
            .unwrap();
        relocs.push(reloc);
    }
    input.push(0x0b);
    let (output, location) = rewrite(&input, relocs.iter().cloned(), edits.clone(), true).unwrap();
    let mut fingerprint = 0u64;
    for byte in &output {
        fingerprint = fingerprint
            .wrapping_mul(0x100000001b3)
            .wrapping_add(u64::from(*byte));
    }
    for offset in 0..=input.len() {
        fingerprint = fingerprint
            .wrapping_mul(0x100000001b3)
            .wrapping_add(location.address(offset as i64).unwrap());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(
            rewrite(
                black_box(&input),
                relocs.iter().cloned(),
                edits.clone(),
                true,
            )
            .unwrap(),
        );
    }
    println!(
        "{{\"ns\":{},\"relocs\":{count},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        output.len()
    );
}

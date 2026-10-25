//! Type-section serialization; input decoding is timed only in parseemit mode.
use bald_binary_write::write_sleb128;
use bald_wasm_binary::binary::uint;
use bald_wasm_types::types::InputTypes;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: u32 = fields[0].parse().unwrap();
    let shape = fields[1];
    let base: u32 = fields[2].parse().unwrap();
    let parse = fields[3] == "parseemit";
    let iterations: usize = args[2].parse().unwrap();
    let mut bytes = Vec::new();
    uint(&mut bytes, count);
    for i in 0..count {
        match shape {
            "struct" => bytes.extend([0x5f, 1, 0x7f, 0]),
            "array" => bytes.extend([0x5e, 0x7f, 0]),
            "recursive" => {
                bytes.extend([0x4e, 2, 0x5f, 1, 0x63]);
                write_sleb128(&mut bytes, i64::from(i * 2 + 1));
                bytes.extend([0, 0x5f, 1, 0x63]);
                write_sleb128(&mut bytes, i64::from(i * 2));
                bytes.push(0);
            }
            "refs" | "mixed" if i > 0 && (shape == "refs" || i % 4 == 0) => {
                bytes.extend([0x5f, 1, 0x63]);
                write_sleb128(&mut bytes, i64::from(i - 1));
                bytes.push(0);
            }
            "subtypes" => {
                bytes.push(0x50);
                uint(&mut bytes, u32::from(i % 32 != 0));
                if i % 32 != 0 {
                    uint(&mut bytes, i - 1);
                }
                bytes.extend([0x5f, 1, 0x7f, 0]);
            }
            "long" => {
                bytes.push(0x60);
                uint(&mut bytes, 256);
                bytes.resize(bytes.len() + 256, 0x7f);
                bytes.push(0);
            }
            _ => bytes.extend([0x60, 2, 0x7f, 0x7e, 1, 0x7f]),
        }
    }
    let mut input = InputTypes::default();
    input.read(&bytes).unwrap();
    let output = input.shifted_section(base).unwrap();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
    let start = Instant::now();
    for _ in 0..iterations {
        if parse {
            let mut input = InputTypes::default();
            input.read(black_box(&bytes)).unwrap();
            black_box(input.shifted_section(black_box(base)).unwrap());
        } else {
            black_box(black_box(&input).shifted_section(black_box(base)).unwrap());
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"bytes\":{},\"fingerprint\":{fingerprint},\"ns\":{}}}",
        output.len(),
        start.elapsed().as_nanos()
    );
}

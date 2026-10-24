//! Parsing is untimed; measure output interning and duplicate-key reuse.
use bald_wasm_binary::binary::uint;
use bald_wasm_types::types::{InputTypes, Types};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("duplicate");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let count = if case == "small" {
        16
    } else if case == "unique" {
        512
    } else {
        16_384
    };
    let mut bytes = Vec::new();
    uint(&mut bytes, count);
    for i in 0..count {
        if case == "dependencies" && i > 0 {
            bytes.extend([0x5f, 1, 0x63]);
            bald_binary_write::write_sleb128(&mut bytes, i64::from(i - 1));
            bytes.push(0);
        } else {
            bytes.push(0x60);
            let params = if case == "unique" { i } else { i % 8 };
            uint(&mut bytes, params);
            bytes.resize(bytes.len() + params as usize, 0x7f);
            bytes.push(0);
        }
    }
    let mut input = InputTypes::default();
    input.read(&bytes).unwrap();
    let mut output = Types::default();
    let map = output.intern_input(&input).unwrap();
    let fingerprint = map
        .iter()
        .fold(0u64, |h, &i| h.wrapping_mul(31).wrapping_add(i.into()));
    let start = Instant::now();
    for _ in 0..iterations {
        let mut output = Types::default();
        black_box(output.intern_input(black_box(&input)).unwrap());
        black_box(output);
    }
    println!(
        "case={case} iterations={iterations} ns={} fingerprint={fingerprint}",
        start.elapsed().as_nanos()
    );
}

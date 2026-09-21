use bald_wasm_binary::binary;
#[path = "../tests/support/mod.rs"]
mod support;
use bald_wasm_types::types::{InputTypes, Types};
use std::{hint::black_box, time::Instant};
fn main() {
    let n = 10_000;
    for name in ["flat", "structs", "recursive", "subtypes"] {
        let mut bytes = Vec::new();
        binary::uint(&mut bytes, n);
        for i in 0..n {
            match name {
                "flat" => bytes.extend([0x60, 2, 0x7f, 0x7e, 1, 0x7f]),
                "structs" => bytes.extend([0x5f, 1, 0x7f, 0]),
                "recursive" => {
                    bytes.extend([0x4e, 2, 0x5f, 1, 0x63]);
                    bald_binary_write::write_sleb128(&mut bytes, i64::from(i * 2 + 1));
                    bytes.extend([0, 0x5f, 1, 0x63]);
                    bald_binary_write::write_sleb128(&mut bytes, i64::from(i * 2));
                    bytes.push(0);
                }
                _ => {
                    bytes.push(0x50);
                    binary::uint(&mut bytes, u32::from(i % 32 != 0));
                    if i % 32 != 0 {
                        binary::uint(&mut bytes, i - 1);
                    }
                    bytes.extend([0x5f, 1, 0x7f, 0]);
                }
            }
        }
        support::compare(&bytes);
        let run = |new: bool| {
            let start = Instant::now();
            for _ in 0..10 {
                if new {
                    let mut input = InputTypes::default();
                    input.read(black_box(&bytes)).unwrap();
                    let mut output = Types::default();
                    black_box(output.intern_input(&input).unwrap());
                    black_box(output.values);
                } else {
                    let mut input = support::old::InputTypes::default();
                    input.read(black_box(&bytes)).unwrap();
                    let mut output = support::old::Types::default();
                    black_box(output.intern_input(&input).unwrap());
                    black_box(output.values);
                }
            }
            start.elapsed().as_nanos() / 10
        };
        for _ in 0..4 {
            run(false);
            run(true);
        }
        let mut old = Vec::new();
        let mut new = Vec::new();
        for i in 0..31 {
            if i % 2 == 0 {
                old.push(run(false));
                new.push(run(true));
            } else {
                new.push(run(true));
                old.push(run(false));
            }
        }
        println!(
            "{{\"case\":\"{name}\",\"groups\":{n},\"before_ns\":{old:?},\"after_ns\":{new:?}}}"
        );
    }
}

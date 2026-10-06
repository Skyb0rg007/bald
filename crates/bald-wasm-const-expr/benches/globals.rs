#[path = "../tests/support/global.rs"]
#[expect(dead_code)]
mod previous;
use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr::global;
use std::{hint::black_box, time::Instant};

fn main() {
    let cases = [
        ("i32", vec![0x41, 42, 0x0b]),
        ("i64", vec![0x42, 0x80, 0x80, 0x80, 0x80, 16, 0x0b]),
        ("null", vec![0xd0, 0x70, 0x0b]),
        ("function", vec![0xd2, 1, 0x0b]),
        ("gc", vec![0x23, 1, 0xd2, 2, 0xd0, 3, 0xfb, 0, 4, 0x0b]),
    ];
    for (name, bytes) in cases {
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..35 {
            for candidate in [round % 2, 1 - round % 2] {
                let start = Instant::now();
                for _ in 0..10_000 {
                    let mut reader = Reader::new(black_box(&bytes));
                    let refs = if candidate == 0 {
                        previous::read(&mut reader)
                    } else {
                        global::read(&mut reader)
                    }
                    .unwrap();
                    black_box((refs, reader.pos));
                }
                if round >= 4 {
                    samples[candidate].push(start.elapsed().as_nanos() as f64 / 10_000.0);
                }
            }
        }
        println!(
            "{name} ns_per_initializer previous={:?} current={:?}",
            samples[0], samples[1]
        );
        samples[0].sort_by(f64::total_cmp);
        samples[1].sort_by(f64::total_cmp);
        println!(
            "{name} previous_ns={:.3} current_ns={:.3} speedup={:.3}",
            samples[0][15],
            samples[1][15],
            samples[0][15] / samples[1][15]
        );
    }
}

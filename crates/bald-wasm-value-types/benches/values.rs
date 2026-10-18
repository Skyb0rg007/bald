use bald_test_support_wasm_value_types as previous;
use bald_wasm_binary::binary::Reader;
use std::{hint::black_box, time::Instant};

fn main() {
    for (name, bytes) in [
        ("scalar", vec![0x7f, 0]),
        ("nullable-abstract", vec![0x63, 0x70, 1]),
        ("nonnull-abstract", vec![0x64, 0x6b, 0]),
        ("small-index", vec![0x63, 3, 1]),
        ("padded-index", vec![0x64, 0x83, 0x80, 0x80, 0x80, 0, 1]),
        ("large-index", vec![0x63, 0xbf, 0x84, 0x3d, 0]),
    ] {
        let methods = [previous::read_global, bald_wasm_value_types::read_global];
        assert_eq!(
            methods[0](&mut Reader::new(&bytes)).unwrap(),
            methods[1](&mut Reader::new(&bytes)).unwrap()
        );
        let mut times = [Vec::new(), Vec::new()];
        for sample in 0..35 {
            for which in [sample % 2, 1 - sample % 2] {
                let start = Instant::now();
                for _ in 0..100_000 {
                    let mut reader = Reader::new(black_box(&bytes));
                    black_box(methods[which](&mut reader).unwrap());
                    black_box(reader.pos);
                }
                if sample >= 4 {
                    times[which].push(start.elapsed().as_nanos() as f64 / 100_000.0);
                }
            }
        }
        for v in &mut times {
            v.sort_by(f64::total_cmp);
        }
        println!("{name} samples_ns: {times:?}");
        println!(
            "{name}: previous_ns={:.2} bald_ns={:.2} speedup={:.2}x samples=31",
            times[0][15],
            times[1][15],
            times[0][15] / times[1][15]
        );
    }
}

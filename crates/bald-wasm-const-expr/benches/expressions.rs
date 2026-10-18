use bald_test_support_wasm_const_expr as previous;
use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr as current;
use std::{hint::black_box, time::Instant};

fn main() {
    let symbols: hashbrown::HashMap<_, _> = [0, 2]
        .into_iter()
        .flat_map(|kind| (0..8).map(move |index| ((kind, index), 128 + index)))
        .collect();
    let types: Vec<u32> = (0..8).map(|i| 65536 + i).collect();
    let mut simd = vec![0xfd, 12];
    simd.extend(0..16);
    simd.push(0x0b);
    let cases = [
        ("function", vec![0xd2, 3, 0x0b]),
        ("null", vec![0xd0, 0x70, 0x0b]),
        ("arithmetic", vec![0x41, 1, 0x41, 2, 0x6a, 0xfb, 28, 0x0b]),
        ("simd", simd),
        (
            "gc_references",
            vec![0x23, 1, 0xd2, 2, 0xd0, 3, 0xfb, 0, 4, 0x0b],
        ),
    ];
    println!(
        "expression_size_bytes previous={} current={}",
        std::mem::size_of::<previous::Expression>(),
        std::mem::size_of::<current::Expression>()
    );
    for (name, bytes) in cases {
        let mut old = previous::Expression::read(&mut Reader::new(&bytes), true).unwrap();
        old.bind(&symbols, 8).unwrap();
        let old = previous::Element {
            ty: 0x70,
            values: vec![old],
        };
        let mut new = current::Expression::read(&mut Reader::new(&bytes), true).unwrap();
        new.bind(&symbols, 8).unwrap();
        let new = current::Element {
            ty: 0x70,
            values: vec![new],
        };
        for emit_only in [false, true] {
            let mut samples = [Vec::new(), Vec::new()];
            for round in 0..35 {
                for candidate in [round % 2, 1 - round % 2] {
                    let mut out = Vec::with_capacity(128);
                    let start = Instant::now();
                    for _ in 0..10_000 {
                        out.clear();
                        if candidate == 0 {
                            if emit_only {
                                old.write(&mut out, black_box(&types), |i| Ok(i + 8192))
                                    .unwrap();
                            } else {
                                let mut value = previous::Expression::read(
                                    &mut Reader::new(black_box(&bytes)),
                                    true,
                                )
                                .unwrap();
                                value.validate_indices(8, 8, 8).unwrap();
                                value.bind(&symbols, 8).unwrap();
                                previous::Element {
                                    ty: 0x70,
                                    values: vec![value],
                                }
                                .write(&mut out, &types, |i| Ok(i + 8192))
                                .unwrap();
                            }
                        } else if emit_only {
                            new.write(&mut out, black_box(&types), |i| Ok(i + 8192))
                                .unwrap();
                        } else {
                            let mut value = current::Expression::read(
                                &mut Reader::new(black_box(&bytes)),
                                true,
                            )
                            .unwrap();
                            value.validate_indices(8, 8, 8).unwrap();
                            value.bind(&symbols, 8).unwrap();
                            current::Element {
                                ty: 0x70,
                                values: vec![value],
                            }
                            .write(&mut out, &types, |i| Ok(i + 8192))
                            .unwrap();
                        }
                        black_box(&out);
                    }
                    if round >= 4 {
                        samples[candidate].push(start.elapsed().as_nanos() as f64 / 10_000.0);
                    }
                }
            }
            println!(
                "{name} emit_only={emit_only} ns_per_expression previous={:?} current={:?}",
                samples[0], samples[1]
            );
            samples[0].sort_by(f64::total_cmp);
            samples[1].sort_by(f64::total_cmp);
            println!(
                "{name} emit_only={emit_only} median_previous_ns={:.2} median_current_ns={:.2} speedup={:.3}",
                samples[0][15],
                samples[1][15],
                samples[0][15] / samples[1][15]
            );
        }
    }
}

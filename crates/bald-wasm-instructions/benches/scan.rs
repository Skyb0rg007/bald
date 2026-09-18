#[path = "../tests/support/mod.rs"]
#[allow(dead_code)]
mod previous;
use std::{hint::black_box, time::Instant};
fn main() {
    let mut simd = vec![0xfd, 12];
    simd.extend([0; 16]);
    simd.push(0x1a);
    let cases = [
        ("scalar", vec![0x41, 1, 0x41, 2, 0x6a, 0x1a]),
        ("memory", vec![0x41, 0, 0x28, 2, 0, 0x1a]),
        ("simd", simd),
        ("atomic", vec![0x41, 0, 0xfe, 0x10, 2, 0, 0x1a]),
        ("control", vec![0x02, 0x40, 0x41, 0, 0x0d, 0, 0x0b]),
        (
            "references",
            vec![
                0xd2, 0x80, 0x80, 0x80, 0x80, 0, 0x1a, 0xfb, 0, 0x80, 0x80, 0x80, 0x80, 0, 0x1a,
            ],
        ),
    ];
    for (name, pattern) in cases {
        let mut body = vec![0];
        for _ in 0..1024 {
            body.extend_from_slice(&pattern);
        }
        body.push(0x0b);
        previous::compare(&body);
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..35 {
            for candidate in [round % 2, 1 - round % 2] {
                let start = Instant::now();
                for _ in 0..100 {
                    let refs = if candidate == 0 {
                        previous::scan(black_box(&body)).unwrap()
                    } else {
                        let mut refs = Vec::new();
                        bald_wasm_instructions::scan(black_box(&body), |r| {
                            refs.push(r);
                            Ok(())
                        })
                        .unwrap();
                        refs
                    };
                    black_box(refs);
                }
                if round >= 4 {
                    samples[candidate].push(start.elapsed().as_nanos() as f64 / 100.0);
                }
            }
        }
        println!(
            "{name} bytes={} ns_per_body previous={:?} current={:?}",
            body.len(),
            samples[0],
            samples[1]
        );
        for row in &mut samples {
            row.sort_by(f64::total_cmp);
        }
        println!(
            "{name} previous_ns={:.2} current_ns={:.2} speedup={:.3}",
            samples[0][15],
            samples[1][15],
            samples[0][15] / samples[1][15]
        );
    }
}

use crate::decode;
use bald_macho_dyld::{Export, encode_exports};
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "component benchmark; run scripts/bench-private-components.py"]
fn decode_bench() {
    let selected = std::env::var("BALD_EXPORT_DECODE_CASE").ok();
    let override_iterations = std::env::var("BALD_EXPORT_DECODE_ITERATIONS")
        .ok()
        .map(|s| s.parse::<usize>().unwrap());
    let cases = [
        (0, "short", 1000000),
        (1, "short", 200000),
        (1, "long", 200000),
        (1, "wide", 200000),
        (1, "prefixes", 200000),
        (32, "short", 1000),
        (32, "long", 1000),
        (32, "wide", 1000),
        (32, "prefixes", 1000),
        (512, "prefixes", 50),
        (4096, "short", 20),
        (4096, "long", 20),
        (4096, "wide", 20),
        (16384, "short", 5),
        (16384, "long", 5),
        (16384, "wide", 5),
    ];
    for (count, shape, iterations) in cases {
        let case = format!("{count}-{shape}");
        if selected.as_ref().is_some_and(|selected| *selected != case) {
            continue;
        }
        let iterations = override_iterations.unwrap_or(iterations);
        let names: Vec<Vec<u8>> = (0..count)
            .map(|i| match shape {
                "short" => format!("_symbol_{i:08x}").into_bytes(),
                "long" => format!("{}_symbol_{i:08x}", "component::".repeat(24)).into_bytes(),
                "wide" => {
                    let mut s = vec![1 + (i % 255) as u8];
                    s.extend_from_slice(format!("symbol_{i:08x}").as_bytes());
                    s
                }
                "prefixes" => {
                    let mut s = b"_prefix".to_vec();
                    s.resize(s.len() + i + 1, b'x');
                    s
                }
                _ => unreachable!(),
            })
            .collect();
        let exports: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| Export {
                name,
                addr: 0x4000 + i as u64 * 16,
                weak: i % 3 == 0,
                thread_local: i % 5 == 0,
                absolute: i % 7 == 0,
                reexport: None,
            })
            .collect();
        let mut expected: Vec<_> = exports
            .iter()
            .map(|e| {
                (
                    e.name.to_vec(),
                    (
                        (if e.thread_local {
                            1
                        } else if e.absolute {
                            2
                        } else {
                            0
                        }) | if e.weak { 4 } else { 0 },
                        e.addr,
                    ),
                )
            })
            .collect();
        let trie = encode_exports(exports);
        let mut output = decode(&trie).unwrap();
        let mut fingerprint = 0u64;
        for (name, (flags, value)) in &output {
            for b in (name.len() as u64)
                .to_le_bytes()
                .into_iter()
                .chain(name.iter().copied())
                .chain(flags.to_le_bytes())
                .chain(value.to_le_bytes())
            {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        expected.sort();
        output.sort();
        assert_eq!(output, expected);
        drop(output);
        drop(expected);
        for _ in 0..3 {
            black_box(decode(&trie).unwrap());
        }
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(decode(black_box(&trie)).unwrap());
        }
        println!(
            "BENCH {{\"case\":\"{case}\",\"iterations\":{iterations},\"entries\":{count},\"bytes\":{},\"fingerprint\":{fingerprint},\"ns\":{}}}",
            trie.len(),
            start.elapsed().as_nanos()
        );
    }
}

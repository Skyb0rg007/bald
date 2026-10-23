mod reference;

use bald_macho_dyld::{Export, encode_exports};
use rayon::ThreadPoolBuilder;

#[test]
fn fixed_size_cache_preserves_complete_tries_flags_duplicates_and_uleb_boundaries() {
    for workers in [1, 4] {
        let pool = ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            let mut seed = 0x12345678u64;
            for case in 0usize..180 {
                let names: Vec<Vec<u8>> = (0..case % 137)
                    .map(|i| {
                        let mut name = if case.is_multiple_of(3) {
                            b"a_shared_prefix_".repeat(case % 11)
                        } else {
                            vec![]
                        };
                        for _ in 0..(i % 23) {
                            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                            name.push((1 + (seed >> 32) % 255) as u8);
                        }
                        name
                    })
                    .collect();
                let make = || {
                    names
                        .iter()
                        .enumerate()
                        .rev()
                        .map(|(i, name)| Export {
                            name,
                            addr: [0, 127, 128, 16383, 16384, u64::MAX][i % 6],
                            weak: i.is_multiple_of(2),
                            absolute: i.is_multiple_of(3),
                            thread_local: i.is_multiple_of(5),
                            reexport: match i % 3 {
                                0 => None,
                                1 => Some(&[]),
                                _ => Some(b"renamed_import"),
                            },
                        })
                        .collect()
                };
                assert_eq!(
                    encode_exports(make()),
                    reference::encode_exports(make()),
                    "workers={workers} case={case}"
                );
            }
            let names: Vec<_> = (0..16_384).map(|i| format!("export_{i:08x}")).collect();
            let make = || {
                names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| Export {
                        name: name.as_bytes(),
                        addr: i as u64 * 128,
                        weak: false,
                        absolute: false,
                        thread_local: false,
                        reexport: None,
                    })
                    .collect()
            };
            assert_eq!(encode_exports(make()), reference::encode_exports(make()));
        });
    }
}

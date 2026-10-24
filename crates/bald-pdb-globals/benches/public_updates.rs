//! Incremental public-record construction, including GSI and address-map updates.
use bald_pdb_globals::globals::replace_publics;
use bald_pdb_index::index::hash_stream;
use bald_pdb_model::PublicSymbol;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("short");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(16384);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(10);
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = format!(
                "symbol_{:016x}",
                if case == "duplicates" { i % 32 } else { i }
            )
            .into_bytes();
            if case == "long" {
                name.extend(std::iter::repeat_n(b'x', 233));
            }
            name
        })
        .collect();
    let publics: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| PublicSymbol {
            name,
            section: 1 + (i % 3) as u16,
            offset: (i * 17) as u32,
            function: i % 2 == 0,
        })
        .collect();
    let hash = hash_stream(&[]).unwrap();
    let mut psi = vec![0; 28];
    psi[..4].copy_from_slice(&(hash.len() as u32).to_le_bytes());
    psi.extend(hash);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        let run = || {
            let mut records = Vec::new();
            let index =
                replace_publics(black_box(&psi), &mut records, black_box(&publics), None).unwrap();
            (records, index)
        };
        let (records, index) = run();
        let fingerprint = records.iter().chain(&index).fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        });
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(run());
        }
        println!(
            "{{\"ns\":{},\"fingerprint\":{fingerprint},\"bytes\":{}}}",
            start.elapsed().as_nanos(),
            records.len() + index.len()
        );
    });
}

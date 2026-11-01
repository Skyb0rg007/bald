//! Complete GSI hash building or retained-index encoding; input setup is untimed.
use bald_pdb_globals::globals::GlobalsHash;
use bald_pdb_index::index::{Entry, hash_stream};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-encode-large-short");
    let parts: Vec<_> = case.split('-').collect();
    let threads: usize = parts[0].parse().unwrap();
    let count = match parts[2] {
        "empty" => 0,
        "small" => 32,
        "medium" => 16384,
        "large" => 262144,
        _ => panic!("unknown size"),
    };
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
    pool.install(|| {
        let names: Vec<_> = (0..count)
            .map(|i| {
                let mut name = format!("symbol_{:016x}", i * 7919).into_bytes();
                if parts[3] == "long" {
                    name.splice(0..0, std::iter::repeat_n(b'X', 233));
                }
                if parts[3] == "mixed" && i % 13 == 0 {
                    name[0] = 0xff;
                }
                name
            })
            .collect();
        let entries: Vec<_> =
            names.iter().enumerate().map(|(i, name)| Entry { name, offset: (i * 8) as u32 }).collect();
        let expected = hash_stream(&entries).unwrap();
        let index = GlobalsHash::parse(&expected).unwrap();
        assert_eq!(index.encode().unwrap(), expected);
        let run =
            || if parts[1] == "encode" { index.encode().unwrap() } else { hash_stream(black_box(&entries)).unwrap() };
        assert_eq!(run(), expected);
        let fingerprint = expected.iter().fold(0u64, |h, &b| h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b)));
        black_box(run());
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(run());
        }
        println!(
            "case={case} iterations={iterations} ns={} entries={count} bytes={} fingerprint={fingerprint}",
            start.elapsed().as_nanos(),
            expected.len()
        );
    });
}

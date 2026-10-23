use bald_output_gdb_cu_vector::dedup_cu_vector;
use rustc_hash::FxHashSet;
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("overlap");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(500);
    let run = |start: u32, end: u32, flags: u32| (start..end).map(move |cu| cu | (flags << 24));
    let input: Vec<u32> = match case {
        "small" => run(0, 6, 0x30).chain(run(0, 6, 0x30)).collect(),
        "small-unique" => run(0, 12, 0x30).collect(),
        "small-alternating" => (0..12).map(|i| (i % 3) | 0x30000000).collect(),
        "boundary" => run(0, 9, 0x30).chain(run(4, 12, 0x30)).collect(),
        "sorted" => run(0, 65536, 0x30).collect(),
        "flags" => run(0, 32768, 0x30).chain(run(0, 32768, 0x90)).collect(),
        "overlap" => run(0, 32768, 0x30).chain(run(16384, 49152, 0x30)).collect(),
        "identical" => run(0, 32768, 0x30).chain(run(0, 32768, 0x30)).collect(),
        "disjoint" => run(32768, 65536, 0x30).chain(run(0, 32768, 0x30)).collect(),
        "last" => run(0, 65535, 0x30).chain(run(65534, 65535, 0x30)).collect(),
        "three" => run(0, 32768, 0x30)
            .chain(run(0, 16384, 0x30))
            .chain(run(0, 16384, 0x30))
            .collect(),
        "shuffled" => {
            let mut state = 0x123456789abcdef0u64;
            (0..65536)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state as u32 % 16384) | 0x30000000
                })
                .collect()
        }
        _ => panic!("unknown case: {case}"),
    };
    let mut unique = BTreeSet::new();
    let expected: Vec<_> = input
        .iter()
        .copied()
        .filter(|&v| unique.insert(v))
        .collect();
    let mut vector = input.clone();
    let mut seen = FxHashSet::default();
    dedup_cu_vector(&mut vector, &mut seen);
    assert_eq!(vector, expected);
    let values = vector.len();
    let fingerprint = vector
        .iter()
        .fold(0u64, |h, &v| h.wrapping_mul(31).wrapping_add(u64::from(v)));
    let start = Instant::now();
    for _ in 0..iterations {
        vector.clear();
        vector.extend_from_slice(&input);
        dedup_cu_vector(black_box(&mut vector), black_box(&mut seen));
        black_box(&vector);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"values\":{values},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

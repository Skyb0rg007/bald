use bald_test_support_pe_prepared::merge_fixture;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("chain-65536");
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(100);
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0u64;
    for _ in 0..iterations {
        let mut p =
            merge_fixture(count, bald_test_support_pe_prepared::MergeShape::parse(shape).expect("a fixture shape"));
        let start = Instant::now();
        bald_pe_directory_merge::apply(black_box(&mut p), &[]).unwrap();
        elapsed += start.elapsed();
        fingerprint = p.placements.iter().flatten().fold(0u64, |h, v| {
            h.wrapping_mul(31).wrapping_add(v.off).wrapping_mul(31).wrapping_add(v.out.index() as u64)
        });
        black_box(&p);
    }
    println!("{{\"ns\":{},\"fingerprint\":{fingerprint}}}", elapsed.as_nanos());
}

//! Full unwind collection; ELF input parsing and fixture construction are untimed.
use bald_eh_frame::collect;
use bald_test_support_eh_frame::Fixture;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-1024-16384-roundrobin");
    let parts: Vec<_> = case.split('-').collect();
    let threads: usize = parts[0].parse().unwrap();
    let cies: usize = parts[1].parse().unwrap();
    let fdes: usize = parts[2].parse().unwrap();
    let iterations: usize = args.get(2).map(|v| v.parse().unwrap()).unwrap_or(10);
    let fixture =
        Fixture::new(cies, fdes, bald_test_support_eh_frame::Shape::parse(parts[3]).expect("a fixture shape"));
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
    pool.install(|| {
        fixture.with_inputs(|diagnostics, files, resolution, placements| {
            let run = || collect(diagnostics, files, resolution, placements).unwrap();
            let fingerprint = fixture.check(&run());
            black_box(run());
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(run());
            }
            println!(
                "case={case} iterations={iterations} ns={} cies={cies} fdes={fdes} fingerprint={fingerprint}",
                start.elapsed().as_nanos()
            );
        })
    });
}

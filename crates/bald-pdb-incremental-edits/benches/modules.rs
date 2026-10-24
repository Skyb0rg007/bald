//! Public DBI module insertion. Fixture cloning and destruction are untimed.
use bald_pdb_incremental_edits::modules::add_modules;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if fields[1] == "long" {
        "directory/".repeat(25)
    } else {
        "src/".to_owned()
    };
    let names: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("{prefix}module{i:08}.cpp"),
                format!("{prefix}object{i:08}.obj"),
            )
        })
        .collect();
    let modules: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, (m, o))| ((m.as_str(), o.as_str()), (i + 10) as u16, (i % 17) as u16))
        .collect();
    let mut fixture = vec![0; 64];
    let old = [(("old.obj", "old.obj"), 7, 2)];
    add_modules(&mut fixture, &old).unwrap();
    if fields[2] == "linker" {
        add_modules(&mut fixture, &[(("* Linker *", ""), 8, 0)]).unwrap();
    }
    fixture.extend_from_slice(&[0xa5; 1024]);
    let mut expected = fixture.clone();
    add_modules(&mut expected, &modules).unwrap();
    let fingerprint = expected
        .iter()
        .fold(0u64, |h, &v| h.wrapping_mul(31).wrapping_add(u64::from(v)));
    for _ in 0..3 {
        let mut bytes = fixture.clone();
        add_modules(&mut bytes, &modules).unwrap();
        black_box(bytes);
    }
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let mut bytes = fixture.clone();
        let start = Instant::now();
        add_modules(black_box(&mut bytes), black_box(&modules)).unwrap();
        elapsed += start.elapsed();
        black_box(bytes);
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
        elapsed.as_nanos()
    );
}

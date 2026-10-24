//! Time removal only; ledger construction, snapshots and path drops are untimed.
use bald_input_cache_notes::dependencies::Ledger;
use std::{
    hint::black_box,
    path::PathBuf,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let removals: usize = parts[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if parts[3] == "long" {
        "build/component/".repeat(16)
    } else {
        "obj/".into()
    };
    let removed: Vec<_> = (0..removals)
        .map(|i| PathBuf::from(format!("{prefix}temporary{i:08}.o")))
        .collect();
    let names: Vec<_> = (0..count)
        .map(|i| match parts[2] {
            "first" if removals != 0 => removed[0].clone(),
            "ends" if removals != 0 && (i == 0 || i + 1 == count) => removed[0].clone(),
            "near" if removals != 0 => removed[i % removals.min(16)].clone(),
            "front" if removals != 0 => removed[i % removals.min(8)].clone(),
            "last" if removals != 0 => removed[removals - 1].clone(),
            "mixed" if removals != 0 && i % 2 == 0 => removed[(i / 2) % removals].clone(),
            "aliases" if removals != 0 && i % 2 == 0 => PathBuf::from(
                removed[(i / 2) % removals]
                    .to_str()
                    .unwrap()
                    .replace('/', "//./"),
            ),
            _ => PathBuf::from(format!("{prefix}retained{i:08}.o")),
        })
        .collect();
    let make = || {
        let ledger = Ledger::new(true);
        for name in &names {
            ledger.record(name);
        }
        ledger
    };
    let check = make();
    check.forget(&removed);
    let output = check.snapshot();
    let fingerprint = output.iter().fold(0u64, |h, p| {
        p.as_os_str()
            .as_encoded_bytes()
            .iter()
            .chain([0].iter())
            .fold(h, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    });
    let mut elapsed = Duration::ZERO;
    let mut done = 0;
    while done < iterations {
        let batch = (iterations - done).min(32);
        let ledgers: Vec<_> = (0..batch).map(|_| make()).collect();
        let start = Instant::now();
        for ledger in &ledgers {
            black_box(ledger).forget(black_box(&removed));
        }
        elapsed += start.elapsed();
        black_box(&ledgers);
        done += batch;
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint},\"remaining\":{}}}",
        elapsed.as_nanos(),
        output.len()
    );
}

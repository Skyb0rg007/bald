//! Snapshot ordering; ledger setup and output validation are untimed.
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
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if parts[2] == "long" {
        "build/component/".repeat(16)
    } else {
        "obj/".into()
    };
    let names: Vec<_> = (0..count)
        .map(|i| PathBuf::from(format!("{prefix}module{i:08}.o")))
        .collect();
    let ledger = Ledger::new(true);
    for i in 0..count {
        let at = i.wrapping_mul(7919) % count;
        ledger.record(&names[at]);
        if parts[1] != "serial" && (parts[1] != "mixed" || at.is_multiple_of(2)) {
            ledger.note(&names[at], (0, at));
        }
        if i.is_multiple_of(4) {
            ledger.record(&names[at]);
        }
    }
    let output = ledger.snapshot();
    assert_eq!(output.len(), count);
    let fingerprint = output
        .iter()
        .flat_map(|p| p.as_os_str().as_encoded_bytes())
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let start = Instant::now();
        let paths = black_box(&ledger).snapshot();
        elapsed += start.elapsed();
        black_box(paths);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}

//! An ignored unit-test adapter for components with crate-private inputs.
//! Fixture I/O and output identity checks stay outside the operation timer.
use std::{hint::black_box, time::Instant};

pub fn input() -> Vec<u8> {
    std::fs::read(std::env::var_os("BALD_COMPONENT_INPUT").expect("component input path")).unwrap()
}

pub fn run(mut operation: impl FnMut() -> Vec<u8>) {
    let iterations: usize = std::env::var("BALD_COMPONENT_ITERATIONS")
        .expect("component iteration count")
        .parse()
        .unwrap();
    let case = std::env::var("BALD_COMPONENT_CASE").expect("component case");
    let expected = operation();
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(&mut operation)());
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(operation(), expected);
    let fingerprint = format!("{:032x}", twox_hash::XxHash3_128::oneshot(&expected));
    println!(
        "\n{}",
        serde_json::json!({"case": case, "iterations": iterations, "ns": ns,
            "fingerprint": fingerprint, "length": expected.len()})
    );
}

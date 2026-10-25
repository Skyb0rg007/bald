//! Complete borrowed symbol lookup, including prefix construction and teardown.
use bald_pe_write_types::find_mangle;
use std::{hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("cpp32-16-16");
    let iterations: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(10000);
    let parts: Vec<_> = case.split('-').collect();
    let kind = parts[0];
    let count: usize = parts[1].parse().unwrap();
    let length: usize = parts[2].parse().unwrap();
    let base = "f".repeat(length);
    let i386 = !matches!(kind, "cpp64" | "miss64" | "off");
    let gnu = matches!(kind, "gnufast" | "missgnu" | "off");
    let query = if i386 && kind != "invalid" {
        format!("_{base}")
    } else {
        base.clone()
    };
    let target = match kind {
        "std" | "early" => Some(format!("_{base}@8")),
        "fast" | "gnufast" => Some(format!("@{base}@8")),
        "vector" => Some(format!("{base}@@16")),
        "cpp32" | "cpp64" => Some(format!("?{base}@@YAHXZ")),
        "miss32" | "miss64" | "missgnu" | "invalid" | "off" => None,
        _ => panic!("unknown case"),
    };
    let mut names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = format!("noise_{i:08x}").into_bytes();
            name.resize(length.max(name.len()), b'x');
            name
        })
        .collect();
    let expected = if count != 0 {
        target.as_deref().map(|target| {
            let at = if kind == "early" { 0 } else { count - 1 };
            names[at] = target.as_bytes().to_vec();
            at
        })
    } else {
        None
    };
    let defined: Vec<_> = names.iter().map(Vec::as_slice).collect();
    let run = || {
        find_mangle(
            black_box(&query),
            black_box(i386),
            black_box(gnu),
            black_box(&defined).iter().copied(),
        )
    };
    let result = run();
    assert_eq!(result, expected.map(|i| defined[i]));
    if let Some(i) = expected {
        assert!(std::ptr::eq(result.unwrap(), defined[i]));
    }
    let bytes = result.map_or(0, <[u8]>::len);
    let fingerprint = result
        .unwrap_or(&[])
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

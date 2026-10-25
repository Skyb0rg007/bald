//! Extract COFF export roots; fixture generation and fingerprinting are untimed.
use bald_pe_extract_types::coff_local_export_target;
use std::{hint::black_box, time::Instant};

fn fingerprint(target: Option<&[u8]>) -> u64 {
    target.map_or(0, |bytes| {
        bytes
            .iter()
            .fold(1u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    })
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("plain-256");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (shape, length) = case.split_once('-').unwrap();
    let length: usize = length.parse().unwrap();
    let inputs: Vec<Vec<u8>> = (0..64)
        .map(|i| {
            let name = format!("s{i:06}_{}", "x".repeat(length.saturating_sub(8)));
            let mut spec = match shape {
                "alias" => format!("{name}=local_{name}").into_bytes(),
                "forwarder" => format!("{name}=MODULE.target_{i}").into_bytes(),
                "attributes" => format!("{name},@17,NONAME,DATA,PRIVATE").into_bytes(),
                "rename" => format!("{name},==imported_{i},EXPORTAS,listed_{i}").into_bytes(),
                _ => name.into_bytes(),
            };
            if shape == "lossy" {
                spec.push(0xff);
            }
            spec
        })
        .collect();
    let mut expected = 0u64;
    for input in &inputs {
        expected = expected.wrapping_add(fingerprint(coff_local_export_target(input)));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        for input in &inputs {
            black_box(coff_local_export_target(black_box(input)));
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"requests\":64,\"fingerprint\":{expected},\"ns\":{}}}",
        start.elapsed().as_nanos()
    );
}

//! Definition-file parsing; fixture construction and fingerprinting are untimed.
use bald_pe_definition::parse_module_definition;
use std::{fmt::Write, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("msvc-large");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let gnu = case.starts_with("gnu");
    let count = if case.ends_with("tiny") {
        1
    } else if case.ends_with("small") {
        64
    } else {
        4096
    };
    let lower = case.starts_with("gnu-lower");
    let (noname, private, data) = if lower {
        ("noname", "private", "data")
    } else {
        ("NONAME", "PRIVATE", "DATA")
    };
    let mut text = String::from("LIBRARY test.dll\nEXPORTS\n");
    for i in 0..count {
        match i % 4 {
            0 => writeln!(
                text,
                "symbol_{i}=internal_{i} @{} {noname} {private}",
                i + 1
            )
            .unwrap(),
            1 => writeln!(text, "\"symbol_{i}\" {data}").unwrap(),
            2 => writeln!(text, "symbol_{i}=OTHER.target_{i}").unwrap(),
            _ => writeln!(text, "symbol_{i}").unwrap(),
        }
    }
    let output = parse_module_definition("bench.def", text.as_bytes(), gnu).unwrap();
    assert_eq!(output.exports.len(), count);
    let fingerprint = output
        .exports
        .iter()
        .flat_map(|s| s.name.iter().chain(s.target.iter()).copied().chain([0]))
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(parse_module_definition("bench.def", black_box(text.as_bytes()), gnu).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"exports\":{count},\"fingerprint\":{fingerprint},\"ns\":{}}}",
        start.elapsed().as_nanos()
    );
}

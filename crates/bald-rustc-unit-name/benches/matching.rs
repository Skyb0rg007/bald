//! Complete codegen-unit matching; input generation and validation are untimed.
use bald_rustc_unit_name::{match_units, unit_name};
use std::{hint::black_box, time::Instant};

fn fixture(count: usize, shape: &str, current: bool) -> Vec<String> {
    (0..count)
        .map(|index| {
            let index = match shape {
                "reverse" if current => count - index - 1,
                "duplicate" => index % 8,
                "incremental-duplicate" => index % 8,
                "single" => 0,
                "incremental-single" => 0,
                "pairs" => index / 2,
                "skew" => usize::from(index % 5 == 0),
                "missing" if current => index + count,
                _ => index,
            };
            match shape {
                "incremental"
                | "incremental-duplicate"
                | "incremental-single"
                | "unicode"
                | "long" => format!(
                    "{}crate-{index:016x}.codegen{index:025x}.{}.rcgu.o",
                    if shape == "unicode" {
                        "编译单元/λ/".into()
                    } else if shape == "long" {
                        "directory/".repeat(30)
                    } else {
                        String::new()
                    },
                    if current { "new0001" } else { "old0001" }
                ),
                "numbered" => format!("crate-extra.crate.0123456789abcdef-cgu.{index}.rcgu.o"),
                "empty" => String::new(),
                "raw" => format!("archive\0成员\t{index}.o"),
                _ => format!("unit_{index:08x}.o"),
            }
        })
        .collect()
}

#[inline(never)]
fn run(recorded: &[String], current: &[String], unknown_size: bool) -> Vec<Option<usize>> {
    if unknown_size {
        match_units(
            black_box(recorded)
                .iter()
                .filter(|_| black_box(true))
                .map(String::as_str),
            black_box(current)
                .iter()
                .filter(|_| black_box(true))
                .map(String::as_str),
        )
    } else {
        match_units(
            black_box(recorded).iter().map(String::as_str),
            black_box(current).iter().map(String::as_str),
        )
    }
}

#[inline(never)]
fn normalize(recorded: &[String]) {
    for name in black_box(recorded) {
        black_box(unit_name(black_box(name)));
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args[1].parse().unwrap();
    let shape = args[2].as_str();
    let iterations: usize = args[3].parse().unwrap();
    let unknown_size = args.get(4).is_some_and(|a| a == "unknown");
    let normalization = args.get(4).is_some_and(|a| a == "normalize");
    let recorded = fixture(count, shape, false);
    let current = fixture(count, shape, true);
    let output = run(&recorded, &current, unknown_size);
    if let Some(path) = args.get(5) {
        let bytes: Vec<_> = output
            .iter()
            .flat_map(|value| value.map_or(u64::MAX, |v| v as u64).to_le_bytes())
            .collect();
        std::fs::write(path, bytes).unwrap();
    }
    let fingerprint = output.iter().fold(0u64, |h, value| {
        h.wrapping_mul(31)
            .wrapping_add(value.map_or(u64::MAX, |v| v as u64))
    });
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        if normalization {
            normalize(&recorded);
        } else {
            black_box(run(&recorded, &current, unknown_size));
        }
    }
    println!(
        "{{\"ns\":{},\"count\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        current.len()
    );
}

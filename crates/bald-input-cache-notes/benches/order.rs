//! Cache-note ordering and cleanup; names, dependencies and fingerprints untimed.
use bald_input_cache_notes::sort_notes;
use std::{hint::black_box, path::PathBuf, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if fields[2] == "long" {
        "build/component/".repeat(16)
    } else {
        "obj/".into()
    };
    let canonical: Vec<_> = (0..count)
        .map(|i| format!("{prefix}module{i:08}.o"))
        .collect();
    let names: Vec<_> = if shape == "aliases" {
        (0..count)
            .map(|i| {
                if i % 2 == 0 {
                    canonical[i / 2].clone()
                } else {
                    canonical[i / 2].replace('/', "//./")
                }
            })
            .collect()
    } else {
        canonical.clone()
    };
    let extra: Vec<_> = if shape == "oversupply" {
        (0..128).map(|i| format!("{prefix}extra{i:08}.o")).collect()
    } else {
        Vec::new()
    };
    let missing: Vec<_> = (0..count)
        .map(|i| format!("{prefix}absent{i:08}.o"))
        .collect();
    let input: Vec<_> = (0..count)
        .map(|i| {
            let key = match shape {
                "ordered" => i,
                "reverse" => count - i - 1,
                _ => i.wrapping_mul(7919) % count,
            };
            names[key].as_str()
        })
        .collect();
    let dependencies: Vec<PathBuf> = match shape {
        "none" => Vec::new(),
        "oversupply" => names.iter().chain(&extra).map(PathBuf::from).collect(),
        "aliases" => canonical
            .iter()
            .chain(canonical.iter().take(count / 2).rev())
            .map(PathBuf::from)
            .collect(),
        "missing" => missing.iter().map(PathBuf::from).collect(),
        "mixed" => names.iter().step_by(2).map(PathBuf::from).collect(),
        "duplicates" => names
            .iter()
            .chain(names.iter().rev())
            .map(PathBuf::from)
            .collect(),
        _ => names.iter().map(PathBuf::from).collect(),
    };
    let mut output = input.clone();
    sort_notes(&mut output, &dependencies, |p| p);
    let fingerprint = output.iter().fold(0u64, |h, p| {
        p.as_bytes()
            .iter()
            .chain([0].iter())
            .fold(h, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        let mut notes = black_box(&input).clone();
        sort_notes(&mut notes, black_box(&dependencies), |p| p);
        black_box(notes);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

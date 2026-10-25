//! Normalize one injected-source path; fixture creation and fingerprints are untimed.
use bald_pdb_model::injected::virtual_name;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let (shape, size) = args[1].split_once('-').unwrap();
    let size: usize = size.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let unit = match shape {
        "lower" => "directory\\view.natvis",
        "upper" => "DIRECTORY\\VIEW.NATVIS",
        "path" => "Directory/View.Natvis/",
        "slashes" => "/",
        "unicode" => "目录/ViÉW/可视化/",
        _ => panic!("unknown shape"),
    };
    let mut name = unit.repeat(size.div_ceil(unit.len()));
    // Use a UTF-8 boundary at or below the requested byte length.
    let mut end = size.min(name.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name.truncate(end);
    let output = virtual_name(&name);
    let fingerprint = output
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let capacity = output.capacity();
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(virtual_name(black_box(&name)));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"capacity\":{capacity}}}",
        start.elapsed().as_nanos()
    );
}

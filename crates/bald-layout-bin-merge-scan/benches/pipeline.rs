use bald_layout_bin_merge_scan::MergePipeline;
use bald_layout_bin_names::DebugOutput;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("disabled-1729");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let (mode, units) = case.split_once('-').unwrap();
    let units: usize = units.parse().unwrap();
    let archive_bytes = match mode {
        "disabled" => 145026152,
        "enabled" => 1 << 30,
        _ => panic!("unknown mode"),
    };
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(MergePipeline::new(
            black_box(units),
            DebugOutput::Keep,
            black_box(archive_bytes),
        ));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"units\":{units},\"archive_bytes\":{archive_bytes}}}",
        start.elapsed().as_nanos()
    );
}

//! Whole parallel-hash call and result destruction; fixture/fingerprint untimed.
use bald_wasm_incr_state::hashes::parallel_hashes;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("many-32");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(20);
    let embedded = args.get(3).is_some_and(|arg| arg == "embedded");
    let _scope = embedded.then(|| bald_execution::Scope::enter(None).unwrap());
    let (shape, width) = case.split_once('-').unwrap();
    let width: usize = width.parse().unwrap();
    let count = match shape {
        "empty" => 0,
        "single" => 1,
        "small" => 64,
        "many" => (16 << 20) / width.max(1),
        "large" => (64 << 20) / width.max(1),
        "skewed" => 262_144,
        _ => panic!("unknown shape"),
    };
    let total = if shape == "skewed" {
        16 << 20
    } else {
        count * width
    };
    let bytes: Vec<_> = (0..total)
        .map(|i| (i.wrapping_mul(4051) >> 7) as u8)
        .collect();
    let inputs: Vec<&[u8]> = if shape == "skewed" {
        (0..count)
            .map(|i| {
                if i + 1 == count {
                    bytes.as_slice()
                } else {
                    &[]
                }
            })
            .collect()
    } else if width == 0 {
        vec![&[]; count]
    } else {
        bytes.chunks_exact(width).collect()
    };
    let run = || parallel_hashes(black_box(&inputs));
    let output = run();
    assert_eq!(output.len(), inputs.len());
    let fingerprint = output.iter().fold(0u64, |hash, &value| {
        hash.wrapping_mul(31).wrapping_add(value)
    });
    drop(output);
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"count\":{},\"bytes\":{total},\"embedded\":{embedded},\"cpus\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        inputs.len(),
        std::thread::available_parallelism().map_or(1, usize::from)
    );
}

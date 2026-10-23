//! Component timings include output allocation and destruction, excluding graph setup.
use bald_call_graph_sort::{Edge, NodeId, sort};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let n = if case == "chain" { 16_384 } else { 200_000 };
    let id = NodeId::from_usize_unchecked;
    let sizes: Vec<_> = (0..n)
        .map(|i| {
            if case == "chain" {
                1
            } else {
                16 + (i * 37 % 512) as u64
            }
        })
        .collect();
    let edges: Vec<_> = (1..n)
        .filter(|i| case != "sparse" || i % 100 == 0)
        .map(|i| Edge {
            from: id(if case == "mixed" {
                (i * 7919 % n) % i
            } else {
                i - 1
            }),
            to: id(i),
            weight: if case == "isolated" { 0 } else { i as u64 + 1 },
        })
        .collect();
    // A deterministic output fingerprint lets the paired runner verify exact order.
    let output = sort(&sizes, &edges);
    let fingerprint = output.iter().fold(0u64, |h, node| {
        h.wrapping_mul(0x100000001b3)
            .wrapping_add(node.index() as u64)
    });
    black_box(sort(&sizes, &edges));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(sort(black_box(&sizes), black_box(&edges)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"nodes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        output.len()
    );
}

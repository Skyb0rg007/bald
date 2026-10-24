//! Cache-directed call-graph sort; graph construction and fingerprinting are untimed.
use bald_call_graph_sort::{Edge, NodeId, cdsort};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("chain");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let n = match case {
        "single" => 2,
        "tiny" => 16,
        "mixed" => 2048,
        _ => 4096,
    };
    let sizes: Vec<_> = (0..n).map(|i| 16 + (i * 37 % 512) as u64).collect();
    let id = NodeId::from_usize_unchecked;
    let mut edges = Vec::new();
    for i in 1..n {
        let (from, to) = match case {
            "self" => (i, i),
            "reverse" => (i, i - 1),
            "fan" => (0, i),
            "mixed" => ((i * 7919 % n) % i, i),
            _ => (i - 1, i),
        };
        for repeat in 0..if case == "duplicates" { 8 } else { 1 } {
            edges.push(Edge {
                from: id(from),
                to: id(to),
                weight: if case == "zero" {
                    0
                } else {
                    (i + repeat) as u64 + 1
                },
            });
        }
    }
    let output = cdsort::sort(&sizes, &edges);
    let fingerprint = output.iter().fold(0u64, |h, n| {
        h.wrapping_mul(0x100000001b3).wrapping_add(n.index() as u64)
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(cdsort::sort(black_box(&sizes), black_box(&edges)));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"nodes\":{n},\"edges\":{}}}",
        start.elapsed().as_nanos(),
        edges.len()
    );
}

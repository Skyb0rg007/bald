//! Complete C3 clustering; graph construction and validation are untimed.
use bald_call_graph_sort::{Edge, NodeId, sort};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("65536-self");
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    assert!(matches!(
        shape,
        "mixed" | "chain" | "self" | "sparse" | "zeros" | "huge"
    ));
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let sizes: Vec<_> = (0..count)
        .map(|i| match shape {
            "chain" => 1,
            "zeros" if i.is_multiple_of(8) => 0,
            "huge" => (1u64 << 53) + (i % 64) as u64,
            _ => 16 + (i * 37 % 512) as u64,
        })
        .collect();
    let mut state = 0x0078_324a_bc91_u64;
    let mut edges = Vec::new();
    for i in 0..count {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if i == 0 && !matches!(shape, "self" | "huge") {
            continue;
        }
        if shape == "sparse" && !i.is_multiple_of(100) {
            continue;
        }
        let from = match shape {
            "mixed" => (i * 7919 % count) % i,
            "self" | "huge" => i,
            _ => i - 1,
        };
        edges.push(Edge {
            from: NodeId::from_usize_unchecked(from),
            to: NodeId::from_usize_unchecked(i),
            weight: match shape {
                "zeros" => 0,
                "self" => state,
                "huge" => (1u64 << 53) + state % 64,
                _ => i as u64 + 1,
            },
        });
    }
    let output = sort(&sizes, &edges);
    let mut touched = vec![false; count];
    for e in &edges {
        touched[e.from.index()] = true;
        touched[e.to.index()] = true;
    }
    let mut seen = vec![false; count];
    for node in &output {
        assert!(touched[node.index()]);
        assert!(!std::mem::replace(&mut seen[node.index()], true));
    }
    assert_eq!(
        output.len(),
        touched
            .iter()
            .enumerate()
            .filter(|&(i, &t)| t && sizes[i] > 0)
            .count()
    );
    if matches!(shape, "self" | "huge") {
        let mut expected: Vec<_> = (0..count).map(NodeId::from_usize_unchecked).collect();
        let density = |i: usize| edges[i].weight as f64 / sizes[i] as f64;
        expected.sort_by(|&a, &b| {
            density(b.index())
                .total_cmp(&density(a.index()))
                .then(a.cmp(&b))
        });
        assert_eq!(output, expected);
    } else if shape == "chain" && count > 1 {
        assert_eq!(
            output,
            (0..count)
                .map(NodeId::from_usize_unchecked)
                .collect::<Vec<_>>()
        );
    }
    let fingerprint = output.iter().fold(0u64, |h, id| {
        h.wrapping_mul(31).wrapping_add(id.index() as u64)
    });
    let nodes = output.len();
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(sort(black_box(&sizes), black_box(&edges)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"nodes\":{nodes},\"edges\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        edges.len()
    );
}

//! Candidate lookup/iteration, with index construction and fingerprinting untimed.
use bald_script_spec_index::{SpecAt, SpecIndex};
use bald_symbol_pattern::Pattern;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let walk = fields[3] == "walk";
    let iterations: usize = args[2].parse().unwrap();
    let prefix = format!(
        ".debug_{}symbol",
        if fields[2] == "long" {
            "x".repeat(240)
        } else {
            String::new()
        }
    );
    let mut index = SpecIndex::default();
    for i in 0..count {
        let name = format!(
            "{prefix}{}",
            if shape == "duplicate" {
                0
            } else if shape == "chains" {
                i % 8
            } else {
                i
            }
        );
        let pattern = if shape == "wildcard" || shape == "mixed" && i % 8 == 0 {
            Pattern::Prefix(prefix.clone())
        } else if shape == "mixed" && i % 16 == 1 {
            Pattern::Any
        } else {
            Pattern::Exact(name)
        };
        index.add(
            SpecAt {
                ordinary: i % 2 == 0,
                priority: i,
                cmd_index: i as u32,
                item_index: i % 3,
            },
            &[pattern],
        );
    }
    index.finish();
    let queries: Vec<_> = (0..64usize)
        .map(|i| {
            if shape == "miss" || count == 0 {
                format!("{prefix}absent{i}").into_bytes()
            } else {
                format!(
                    "{prefix}{}",
                    if shape == "duplicate" {
                        0
                    } else if shape == "chains" {
                        i % count.min(8)
                    } else {
                        i.wrapping_mul(7919) % count
                    }
                )
                .into_bytes()
            }
        })
        .collect();
    let fingerprint = queries.iter().fold(0u64, |h, q| {
        index.candidates(q).fold(h, |h, at| {
            h.wrapping_mul(31)
                .wrapping_add(at.cmd_index as u64)
                .wrapping_add((at.item_index as u64) << 32)
                .wrapping_add(u64::from(at.ordinary))
        })
    });
    let start = Instant::now();
    for i in 0..iterations {
        let candidates = black_box(&index).candidates(black_box(&queries[i & 63]));
        if walk {
            black_box(candidates.fold(0usize, |sum, at| sum.wrapping_add(at.cmd_index as usize)));
        } else {
            black_box(candidates);
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

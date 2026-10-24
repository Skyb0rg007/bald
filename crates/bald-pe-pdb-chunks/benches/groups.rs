//! Group construction and destruction, with borrowed inputs prepared untimed.
use bald_pe_pdb_chunks::{Member, groups};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let iterations: usize = args[2].parse().unwrap();
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let long = fields[2] == "long";
    let distinct = match shape {
        "one" => 1,
        "few" => 8,
        _ => count.max(1),
    };
    let names: Vec<_> = (0..distinct)
        .map(|i| {
            format!(
                ".{}text$group{i:08}",
                if long {
                    "long".repeat(64)
                } else {
                    String::new()
                }
            )
            .into_bytes()
        })
        .collect();
    let members: Vec<Member<'_>> = (0..count)
        .map(|i| {
            let key = match shape {
                "reverse" => count - i - 1,
                "random" => i.wrapping_mul(7919) % distinct,
                _ => i % distinct,
            };
            (1, names[key].as_slice(), 0x60500020, (i * 16) as u32, 8)
        })
        .collect();
    let fingerprint = groups(members.iter().copied()).iter().fold(0u64, |h, g| {
        g.name
            .iter()
            .fold(h ^ u64::from(g.offset) ^ u64::from(g.size), |h, &b| {
                h.wrapping_mul(31).wrapping_add(u64::from(b))
            })
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(groups(black_box(&members).iter().copied()));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

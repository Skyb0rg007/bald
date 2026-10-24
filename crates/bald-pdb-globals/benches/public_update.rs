//! Incremental public-symbol updates; fixture construction is untimed.
use bald_pdb_globals::globals::replace_publics;
use bald_pdb_index::index::{Entry, hash_stream, named_record_size};
use bald_pdb_model::PublicSymbol;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("medium-long");
    let (size, shape) = case.split_once('-').unwrap();
    let count = match size {
        "empty" => 0,
        "single" => 1,
        "small" => 32,
        "medium" => 16384,
        "large" => 131072,
        _ => panic!("bad size"),
    };
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = if shape == "long" {
                vec![b'X'; 240]
            } else {
                Vec::new()
            };
            name.extend_from_slice(format!("symbol_{:08x}", i * 7919).as_bytes());
            if shape == "mixed" && i % 7 == 0 {
                name[0] = 0xff;
            }
            name
        })
        .collect();
    let mut global = Vec::new();
    let mut entries = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let offset = global.len() as u32;
        let size = named_record_size(name).unwrap();
        global.resize(global.len() + size, 0);
        let r = &mut global[offset as usize..];
        r[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        r[2..4].copy_from_slice(&0x110eu16.to_le_bytes());
        r[8..12].copy_from_slice(&((i * 16) as u32).to_le_bytes());
        r[12..14].copy_from_slice(&1u16.to_le_bytes());
        r[14..14 + name.len()].copy_from_slice(name);
        entries.push(Entry { name, offset });
    }
    let hash = hash_stream(&entries).unwrap();
    let mut psi = vec![0u8; 28];
    psi[..4].copy_from_slice(&(hash.len() as u32).to_le_bytes());
    psi[4..8].copy_from_slice(&((count * 4) as u32).to_le_bytes());
    psi.extend_from_slice(&hash);
    for entry in &entries {
        psi.extend_from_slice(&entry.offset.to_le_bytes());
    }
    let changed: Vec<_> = names
        .iter()
        .enumerate()
        .step_by(2)
        .map(|(i, name)| PublicSymbol {
            name,
            section: 1,
            offset: (i * 16 + 8) as u32,
            function: false,
        })
        .collect();
    let run = || {
        let mut records = global.clone();
        let output = replace_publics(&psi, &mut records, &changed, None).unwrap();
        (output, records)
    };
    let (output, records) = run();
    let fingerprint = output
        .iter()
        .chain(&records)
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

//! Merging objects that share a header's types, as a large C++ build does.
//! `cyclic` puts a reference cycle in the shared types, ahead of most of
//! them, as some MSVC objects have; `acyclic` is the same graph without it.
//! Prints the median time and the merged type count.
use bald_pdb_model::TypeSource;
use bald_pdb_type_merge::types::merge_sources_with_servers_timed;
use std::{hint::black_box, time::Instant};

const FIRST: u32 = 0x1000;

fn record(stream: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let size = (4 + payload.len()).next_multiple_of(4);
    stream.extend_from_slice(&((size - 2) as u16).to_le_bytes());
    stream.extend_from_slice(&kind.to_le_bytes());
    stream.extend_from_slice(payload);
    for n in (1..=size - 4 - payload.len()).rev() {
        stream.push(0xf0 + n as u8);
    }
}
fn pointer(stream: &mut Vec<u8>, target: u32) {
    record(stream, 0x1002, &[target.to_le_bytes(), 0x1000cu32.to_le_bytes()].concat());
}

/// `shared` header records (a chain, with a ring of eight at `shared / 8`
/// when `cyclic`), then `own` arrays named for the object.
fn object(object: usize, shared: u32, own: u32, cyclic: bool) -> Vec<u8> {
    let mut stream = 4u32.to_le_bytes().to_vec();
    let ring = shared / 8;
    for i in 0..shared {
        if cyclic && (ring..ring + 8).contains(&i) {
            let next = if i + 1 == ring + 8 { ring } else { i + 1 };
            pointer(&mut stream, FIRST + next);
        } else if i == 0 {
            pointer(&mut stream, 0x74);
        } else {
            let mut args = 2u32.to_le_bytes().to_vec();
            args.extend_from_slice(&(FIRST + i - 1).to_le_bytes());
            args.extend_from_slice(&(0x70 + i % 7).to_le_bytes());
            record(&mut stream, 0x1201, &args);
        }
    }
    for i in 0..own {
        let mut array = (FIRST + i * 7 % shared).to_le_bytes().to_vec();
        array.extend_from_slice(&0x23u32.to_le_bytes());
        array.extend_from_slice(&8u16.to_le_bytes());
        array.extend_from_slice(format!("o{object}_{i}\0").as_bytes());
        record(&mut stream, 0x1503, &array);
    }
    stream
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("cyclic");
    let objects: usize = args.get(2).map_or(1500, |n| n.parse().unwrap());
    let iterations: usize = args.get(3).map_or(5, |n| n.parse().unwrap());
    let cyclic = match case {
        "cyclic" => true,
        "acyclic" => false,
        _ => panic!("case is cyclic or acyclic"),
    };
    let streams: Vec<Vec<u8>> = (0..objects).map(|i| object(i, 2000, 200, cyclic)).collect();
    let names: Vec<String> = (0..objects).map(|i| format!("o{i}.obj")).collect();
    let sources: Vec<_> = streams.iter().zip(&names).map(|(types, name)| TypeSource { name, types }).collect();
    let bytes: usize = streams.iter().map(Vec::len).sum();
    let mut times = Vec::new();
    let mut types = 0;
    let mut phases: Vec<(String, Vec<std::time::Duration>)> = Vec::new();
    for _ in 0..iterations {
        let start = Instant::now();
        let mut last = start;
        let mut phase = 0;
        let merged = merge_sources_with_servers_timed(black_box(&sources), None, &[], &mut |name| {
            if phases.len() == phase {
                phases.push((name.to_owned(), Vec::new()));
            }
            phases[phase].1.push(last.elapsed());
            last = Instant::now();
            phase += 1;
        })
        .unwrap();
        times.push(start.elapsed());
        types = merged.types.len();
    }
    // Phases are the parallel merger's; none means the scalar merger ran.
    for (name, times) in &mut phases {
        times.sort();
        println!("  {name}: median {:?}", times[times.len() / 2]);
    }
    times.sort();
    println!(
        "{case}: {objects} objects, {} MiB input, {types} merged types, median {:?}",
        bytes >> 20,
        times[times.len() / 2]
    );
}

//! Complete snapshot construction and destruction; input setup/encoding untimed.
use bald_wasm_incr_snapshot::record::{InputFile, InputKind, Placed, record};
use bald_wasm_incr_state::stamp::OutputStamp;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};
const OBJECT: &[u8] = include_bytes!("../tests/fixtures/record-object.o");
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed-4096-32");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(30);
    let fields: Vec<_> = case.split('-').collect();
    let shape = fields[0];
    let count: usize = fields[1].parse().unwrap();
    let length: usize = fields[2].parse().unwrap();
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = format!("input_{i:08x}");
            name.extend(std::iter::repeat_n('x', length.saturating_sub(name.len())));
            name
        })
        .collect();
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| shape != "packed" || *i == 0)
        .map(|(i, name)| InputFile {
            path: name.clone(),
            data: OBJECT,
            kind: match shape {
                "opaque" => InputKind::Opaque,
                "objects" | "placed" => InputKind::Object,
                "archive" => InputKind::Archive(vec![(name.as_str(), OBJECT)]),
                "packed" => InputKind::Archive(if i == 0 {
                    names.iter().map(|name| (name.as_str(), OBJECT)).collect()
                } else {
                    Vec::new()
                }),
                "mixed" => match i % 3 {
                    0 => InputKind::Object,
                    1 => InputKind::Archive(vec![(name.as_str(), OBJECT)]),
                    _ => InputKind::Opaque,
                },
                _ => panic!("unknown shape"),
            },
        })
        .collect();
    let placements = || {
        if shape == "placed" {
            names
                .iter()
                .map(|name| Placed {
                    name: name.clone(),
                    structure: 0,
                    segments: Default::default(),
                    customs: Vec::new(),
                    code_offsets: false,
                    offsets: Vec::new(),
                    code: Vec::new(),
                    data: Vec::new(),
                    replace: Default::default(),
                })
                .collect()
        } else {
            Vec::new()
        }
    };
    let stamp = OutputStamp::from_words([8, 2, 3, 4, 5]);
    let run = || record(b"\0asm\x01\0\0\0", stamp, black_box(&files), placements()).unwrap();
    let snapshot = run();
    let bytes = snapshot.encode();
    let size = bytes.len();
    let fingerprint = bytes.iter().fold(0u64, |hash, &byte| hash.wrapping_mul(31).wrapping_add(u64::from(byte)));
    drop(bytes);
    drop(snapshot);
    for _ in 0..3 {
        black_box(run());
    }
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let placed = placements();
        let start = Instant::now();
        black_box(record(b"\0asm\x01\0\0\0", stamp, black_box(&files), placed).unwrap());
        elapsed += start.elapsed();
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}

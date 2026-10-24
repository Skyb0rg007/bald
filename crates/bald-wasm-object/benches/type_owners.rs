//! Public type-relocation owner lookup. Fixture construction is untimed.
use bald_wasm_object::object::{
    Chunk, Object,
    relocations::{Narrow, Representation, Wide},
};
use std::{hint::black_box, time::Instant};

fn run<R: Representation>(
    case: &str,
    functions: usize,
    refs: usize,
    shape: &str,
    iterations: usize,
) {
    let mut object = Object::default();
    let mut records = Vec::new();
    if shape == "prefix" {
        for i in 0..functions * refs {
            records.push(R::encode(6, (i * 5) as u32, (i % 4096) as u32, 0).unwrap());
        }
    }
    for i in 0..functions {
        if shape == "gaps" {
            records.push(R::encode(6, 0, 4096, 0).unwrap());
        }
        let start = records.len();
        for j in 0..refs {
            let kind = match shape {
                "none" | "outside" | "prefix" => 0,
                "mixed" if j % 4 != 0 => 0,
                _ => 6,
            };
            records.push(R::encode(kind, (j * 5) as u32, ((i * 31 + j) % 4096) as u32, 0).unwrap());
        }
        let mut chunk = Chunk::new(&[], 0);
        chunk.relocs = start..records.len();
        object.code.push(chunk);
    }
    if shape == "reverse" {
        object.code.reverse();
    }
    if shape == "traps" {
        for _ in 0..17 {
            object.code.push(Chunk::new(&[], 0));
        }
    }
    if shape == "outside" {
        for i in 0..functions * refs {
            records.push(R::encode(6, (i * 5) as u32, (i % 4096) as u32, 0).unwrap());
        }
    }
    object.relocations = R::finish(records);
    let scan = || {
        let mut fingerprint = 0u64;
        let mut count = 0usize;
        black_box(&object).type_relocs(|owner, index| {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(owner as u64);
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(index));
            count += 1;
        });
        (count, fingerprint)
    };
    let identity = scan();
    for _ in 0..3 {
        black_box(scan());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(scan());
    }
    println!(
        "case={case} iterations={iterations} matches={} fingerprint={} ns={}",
        identity.0,
        identity.1,
        start.elapsed().as_nanos()
    );
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let functions = fields[0].parse().unwrap();
    let refs = fields[1].parse().unwrap();
    let iterations = args[2].parse().unwrap();
    match fields[3] {
        "narrow" => run::<Narrow>(case, functions, refs, fields[2], iterations),
        "wide" => run::<Wide>(case, functions, refs, fields[2], iterations),
        _ => panic!("unknown representation"),
    }
}

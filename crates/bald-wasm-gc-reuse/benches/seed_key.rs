//! Time complete cache-key construction with dimensionally valid seed sets.
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_gc_reuse::{Seeds, key};
use bald_wasm_object::object::{Chunk, Object};
use bald_wasm_values::reachable::Reachable;
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let rows: usize = fields[0].parse().unwrap();
    let columns: usize = fields[1].parse().unwrap();
    let stride: usize = fields[2].parse().unwrap();
    let mode = fields[3];
    let iterations: usize = args[2].parse().unwrap();
    let objects: Vec<_> = (0..rows)
        .map(|row| Object {
            name: format!("object{row:08}.o"),
            code: (0..columns)
                .map(|i| Chunk::new(&[0, 0x0b], u32::try_from(i * 2).unwrap()))
                .collect(),
            data: (0..columns).map(|_| Chunk::new(&[], 0)).collect(),
            ..Object::default()
        })
        .collect();
    let mut seeds = if mode == "bits" {
        Reachable::from_bits(
            (0..rows)
                .map(|row| (row * columns.div_ceil(64), columns))
                .collect(),
            vec![0; rows * columns.div_ceil(64)],
        )
    } else {
        Reachable::new(std::iter::repeat_n(columns, rows), mode == "dense")
    };
    if stride != 0 {
        for row in (0..rows).rev() {
            for column in (0..columns).step_by(stride).rev() {
                seeds.insert((row, column));
            }
        }
    }
    let defs = Definitions::new();
    let active = vec![true; rows];
    let empty = BTreeSet::new();
    let proof = || {
        key(
            black_box(&objects),
            &defs,
            &active,
            Seeds {
                code: &seeds,
                data: &seeds,
                globals: &empty,
                tags: &empty,
            },
            b"seed-key-benchmark",
        )
    };
    let fingerprint = u128::from_le_bytes(proof());
    for _ in 0..3 {
        black_box(proof());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(proof());
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint:032x} ns={}",
        start.elapsed().as_nanos()
    );
}

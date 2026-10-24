//! Complete global ordering; object/reference construction is untimed.
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_global_order::order;
use bald_wasm_object::object::relocations::{Narrow, Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc, Symbol};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let count: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(4096);
    let width: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(64);
    let shape = args.get(3).map(String::as_str).unwrap_or("ordered");
    let iterations: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(10);
    let mut object = Object {
        name: "globals.o".into(),
        ..Object::default()
    };
    let mut all = Vec::new();
    for i in 0..count {
        object.symbols.push(Symbol {
            kind: 2,
            flags: 0,
            index: i as u32,
            offset: 0,
            size: 0,
            alignment: 0,
            name: "global",
        });
        let mut refs = Vec::new();
        let mut relocs = Vec::new();
        for (j, target) in (i.saturating_sub(width)..i).enumerate() {
            let start = 1 + j * 6;
            refs.push(GlobalRef {
                start,
                end: start + 5,
                kind: 2,
                index: target as u32,
            });
            if shape == "implicit" || (shape == "sparse" && j % 2 != 0) {
                continue;
            }
            let reloc = Reloc {
                kind: 7,
                offset: start,
                index: target as u32,
                addend: 0,
            };
            relocs.push(reloc.clone());
            if shape == "duplicates" {
                relocs.push(Reloc { index: 0, ..reloc });
            }
        }
        if shape == "unsorted" {
            relocs.reverse();
        }
        if shape == "reverse-refs" {
            refs.reverse();
        }
        let first = all.len();
        all.extend(relocs);
        let mut chunk = Chunk::new(&[], 0);
        chunk.relocs = first..all.len();
        object.defined_globals.push(chunk);
        object.global_refs.push(refs);
    }
    object.relocations = if shape == "wide" {
        Wide::finish(all)
    } else {
        Narrow::finish(
            all.iter()
                .map(|r| Narrow::encode(r.kind, r.offset as u32, r.index, r.addend).unwrap())
                .collect(),
        )
    };
    let objects = [object];
    let mut original: Vec<_> = (0..count).map(|i| (0, i)).collect();
    if shape == "reversed" {
        original.reverse();
    }
    let mut output = original.clone();
    order(&objects, &mut output, |r| r).unwrap();
    if shape != "reversed" || width != 0 {
        assert_eq!(output, (0..count).map(|i| (0, i)).collect::<Vec<_>>());
    }
    let mut wire = Vec::new();
    for &(o, i) in &output {
        wire.extend_from_slice(&(o as u64).to_le_bytes());
        wire.extend_from_slice(&(i as u64).to_le_bytes());
    }
    if let Some(path) = args.get(5) {
        std::fs::write(path, &wire).unwrap();
    }
    let fingerprint = wire.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut globals = original.clone();
        order(black_box(&objects), black_box(&mut globals), |r| r).unwrap();
        black_box(globals);
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

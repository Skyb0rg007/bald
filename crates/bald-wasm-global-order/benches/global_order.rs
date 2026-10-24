//! Global dependency planning and ordering; object construction is untimed.
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_global_order::order;
use bald_wasm_object::object::{Chunk, Object, Symbol};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-ordered");
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let mut object = Object {
        name: "globals.o".into(),
        ..Object::default()
    };
    for i in 0..count {
        object.defined_globals.push(Chunk::new(&[], 0));
        object.symbols.push(Symbol {
            kind: 2,
            flags: 0,
            index: i as u32,
            offset: 0,
            size: 0,
            alignment: 0,
            name: "global",
        });
        let mut references = Vec::new();
        let width = if shape == "fanout" { 4 } else { 1 };
        if shape != "none" {
            for target in i.saturating_sub(width)..i {
                references.push(GlobalRef {
                    start: references.len(),
                    end: references.len() + 1,
                    kind: 2,
                    index: target as u32,
                });
            }
        }
        object.global_refs.push(references);
    }
    let objects = [object];
    let mut original: Vec<_> = (0..count).map(|i| (0, i)).collect();
    if shape == "reversed" {
        original.reverse();
    }
    let mut output = original.clone();
    order(&objects, &mut output, |r| r).unwrap();
    assert_eq!(output, (0..count).map(|i| (0, i)).collect::<Vec<_>>());
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &(_, i)| h.wrapping_mul(31).wrapping_add(i as u64));
    let start = Instant::now();
    for _ in 0..iterations {
        let mut globals = original.clone();
        order(black_box(&objects), black_box(&mut globals), |r| r).unwrap();
        black_box(globals);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"globals\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

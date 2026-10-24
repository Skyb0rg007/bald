//! Complete code-relocation validation with reused parsed input.
use bald_wasm_code_relocs::code_relocs::check_code_relocations;
use bald_wasm_object::object::relocations::{Narrow, Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-data");
    let (count, mode) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let functions = if mode.ends_with("-many") { 1024 } else { 1 };
    let mode = mode.strip_suffix("-many").unwrap_or(mode);
    assert!(matches!(
        mode,
        "data" | "wide" | "sparse" | "none" | "types" | "unordered"
    ));
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let mut bytes = vec![0]; // No locals.
    let mut rows = Vec::new();
    let mut expected = Vec::new();
    for _ in 0..count {
        bytes.push(if mode == "types" {
            0x02
        } else if mode == "none" {
            0x10
        } else {
            0x41
        });
        rows.push(Reloc {
            kind: if mode == "types" {
                6
            } else if mode == "none" {
                0
            } else {
                4
            },
            offset: bytes.len(),
            index: 0,
            addend: 0,
        });
        bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0]);
        if mode == "types" {
            bytes.push(0x0b); // End the empty typed block.
        } else if mode != "none" {
            bytes.push(0x1a); // Drop the relocated i32 constant.
        }
        if matches!(mode, "data" | "wide" | "unordered") {
            bytes.extend_from_slice(&[0xfc, 9]); // data.drop 0
            expected.push((bytes.len(), 0));
            bytes.push(0);
        }
    }
    if mode == "sparse" {
        bytes.extend_from_slice(&[0xfc, 9]);
        expected.push((bytes.len(), 0));
        bytes.push(0);
    }
    bytes.push(0x0b);
    if mode == "unordered" {
        rows.reverse();
    }
    let mut all_rows = Vec::with_capacity(rows.len() * functions);
    let mut code = Vec::with_capacity(functions);
    for _ in 0..functions {
        let mut chunk = Chunk::new(&bytes, 0);
        let start = all_rows.len();
        all_rows.extend(rows.iter().cloned());
        chunk.relocs = start..all_rows.len();
        code.push(chunk);
    }
    let relocations = if mode == "wide" {
        Wide::finish(all_rows)
    } else {
        Narrow::finish(
            all_rows
                .iter()
                .map(|r| Narrow::encode(r.kind, r.offset as u32, r.index, r.addend).unwrap())
                .collect(),
        )
    };
    let mut object = Object {
        code,
        relocations,
        data: vec![Chunk::new(&[], 0)],
        runtime_data_segments: vec![true],
        ..Object::default()
    };
    object.type_info.read(&[1, 0x60, 0, 0]).unwrap();
    check_code_relocations(&mut object).unwrap();
    assert_eq!(object.code_data_refs, vec![expected; functions]);
    assert_eq!(object.code_element_refs, vec![Vec::new(); functions]);
    let fingerprint = object
        .code_data_refs
        .iter()
        .flatten()
        .fold(0u64, |h, &(offset, index)| {
            h.wrapping_mul(31)
                .wrapping_add(offset as u64)
                .wrapping_add(index as u64)
        });
    let start = Instant::now();
    for _ in 0..iterations {
        check_code_relocations(black_box(&mut object)).unwrap();
        black_box(&object.code_data_refs);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"relocations_per_function\":{count},\"functions\":{functions},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

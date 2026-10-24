use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_uses::uses::{FileWrites, Uses, encode};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("types-dense-4096");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let parts: Vec<_> = case.split('-').collect();
    let mode = parts[0];
    let shape = parts[1];
    let count: usize = parts[2].parse().unwrap();
    let types = mode == "types" || mode == "both";
    let globals = mode == "globals" || mode == "both";
    let retained = if shape == "append" { 0 } else { count };
    let counts = vec![1u16; if types { retained } else { 0 }];
    let old_globals: Vec<_> = (0..if globals { retained } else { 0 })
        .map(|i| 8 + i as u32 * 8)
        .collect();
    let [type_file, global_file] = encode([7; 16], &counts, &[old_globals]);
    let mut uses = Uses::decode(&type_file, &global_file, &[7; 16]).unwrap();
    let step = match shape {
        "dense" | "append" | "unchanged" => 1,
        "gaps" => 32,
        "sparse" => 128,
        _ => panic!("unknown shape"),
    };
    let selected: Vec<_> = (0..count).step_by(step).collect();
    if shape != "unchanged" {
        if types {
            let new = Map::embedded(
                selected
                    .iter()
                    .map(|&i| Index {
                        space: Space::Type,
                        value: FIRST + i as u32,
                    })
                    .collect(),
            );
            let empty = Map::embedded(vec![]);
            let old = if shape == "append" { &empty } else { &new };
            assert!(uses.move_types(old, &new, count).unwrap().is_empty());
        }
        if globals {
            let new: Vec<_> = selected.iter().map(|&i| 8 + i as u32 * 8).collect();
            let old = if shape == "append" {
                &[][..]
            } else {
                new.as_slice()
            };
            assert!(uses.move_globals(old, &new).unwrap().is_empty());
        }
    }
    let output = uses.writes([9; 16]);
    let final_counts = vec![1u16; if types { count } else { 0 }];
    let final_globals = (0..if globals { count } else { 0 })
        .map(|i| 8 + i as u32 * 8)
        .collect();
    let expected = encode([9; 16], &final_counts, &[final_globals]);
    assert_eq!(apply(&type_file, &output[0]), expected[0]);
    assert_eq!(apply(&global_file, &output[1]), expected[1]);
    drop(expected);
    let identity = fingerprint(&output);
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(uses.writes(black_box([9; 16])));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"identity\":{identity}}}",
        start.elapsed().as_nanos()
    );
}

fn apply(original: &[u8], (writes, len): &FileWrites) -> Vec<u8> {
    let mut file = original.to_vec();
    file.resize(*len as usize, 0);
    for (offset, bytes) in writes {
        file[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
    }
    file
}

fn fingerprint(output: &[FileWrites; 2]) -> u64 {
    let mut hash = 0u64;
    for (writes, len) in output {
        for byte in len
            .to_le_bytes()
            .into_iter()
            .chain((writes.len() as u64).to_le_bytes())
        {
            hash = hash.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
        for (at, bytes) in writes {
            for byte in at
                .to_le_bytes()
                .into_iter()
                .chain((bytes.len() as u64).to_le_bytes())
                .chain(bytes.iter().copied())
            {
                hash = hash.wrapping_mul(31).wrapping_add(u64::from(byte));
            }
        }
    }
    hash
}

//! Full string-table batches; input names and hashes are prepared outside timing.
use bald_macho_strtab::{InternedNames, Pending, commit_pending, intern_deferred, intern_hashed};
use std::{hint::black_box, time::Instant};

fn batch(case: &str, inputs: &[(Vec<u8>, u64)]) -> (Vec<u8>, u64) {
    let mut bytes = vec![0];
    let mut names = InternedNames::default();
    if !case.ends_with("growth") {
        names.reserve(inputs.len());
    }
    let mut offsets = 0u64;
    if case.starts_with("deferred") {
        let mut pending = Pending::new(bytes.len());
        for (name, hash) in inputs {
            offsets = offsets.wrapping_add(
                intern_deferred(
                    &bytes,
                    &mut names,
                    &mut pending,
                    name,
                    *hash,
                    case != "deferred_unrecorded",
                )
                .unwrap() as u64,
            );
        }
        commit_pending(&mut bytes, pending);
    } else {
        for (name, hash) in inputs {
            offsets = offsets
                .wrapping_add(intern_hashed(&mut bytes, &mut names, name, *hash).unwrap() as u64);
        }
    }
    (bytes, offsets)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("direct_unique");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let n = if case.ends_with("collision") {
        256
    } else if case.ends_with("single") {
        1
    } else if case.ends_with("small") {
        16
    } else {
        65536
    };
    let inputs: Vec<_> = (0..n)
        .map(|i| {
            let id = if case.ends_with("repeat") {
                i % 64
            } else if case.ends_with("mixed") {
                i / 4
            } else {
                i
            };
            let name =
                format!("_ZN12SymbolModule21function_with_context17h{id:016x}E").into_bytes();
            let hash = if case.ends_with("collision") {
                7
            } else {
                bald_name_table::hash_bytes(&name)
            };
            (name, hash)
        })
        .collect();
    let (bytes, offsets) = batch(case, &inputs);
    let fingerprint = bytes.iter().fold(offsets, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let length = bytes.len();
    drop(bytes);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(batch(black_box(case), black_box(&inputs)));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"length\":{length},\"names\":{n}}}",
        start.elapsed().as_nanos()
    );
}

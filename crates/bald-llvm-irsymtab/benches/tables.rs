//! Borrow table blobs from complete bitcode; setup and fingerprints are untimed.
use bald_llvm_irsymtab::bitstream::extract;
use bald_llvm_irsymtab::linker_symbols;
use bald_test_support_bitcode::{Writer, blob};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("many");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let symbols = case.starts_with("symbols:");
    let path = case.strip_prefix("symbols:").unwrap_or(case);
    let bytes = if path.ends_with(".bc") {
        std::fs::read(path).unwrap()
    } else {
        let mut file = Writer::bitcode();
        for _ in 0..if case == "one" { 1 } else { 1024 } {
            file.block(8, &[0; 4]);
        }
        file.block(25, &blob(b"symbols"));
        file.block(23, &blob(b"strings"));
        file.bytes
    };
    let (fingerprint, elapsed) = if symbols {
        let symbols = linker_symbols(&bytes).unwrap();
        let fingerprint = symbols.iter().fold(0u64, |h, (name, kind)| {
            name.iter().fold(h.wrapping_add(*kind as u64), |h, &b| {
                h.wrapping_mul(31).wrapping_add(u64::from(b))
            })
        });
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(linker_symbols(black_box(&bytes)).unwrap());
        }
        (fingerprint, start.elapsed())
    } else {
        let tables = extract(&bytes).unwrap();
        let fingerprint = tables
            .symbols
            .iter()
            .chain(tables.strings)
            .fold(tables.modules as u64, |h, &b| {
                h.wrapping_mul(31).wrapping_add(u64::from(b))
            });
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(extract(black_box(&bytes)).unwrap());
        }
        (fingerprint, start.elapsed())
    };
    println!(
        "{{\"ns\":{},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        bytes.len()
    );
}

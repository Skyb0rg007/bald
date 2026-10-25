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
        for _ in 0..if case == "many" { 1024 } else { 1 } {
            file.block(8, &[0; 4]);
        }
        if let Some(width) = case.strip_prefix("fixed-") {
            let unaligned = width.ends_with("-unaligned");
            let width: usize = width.trim_end_matches("-unaligned").parse().unwrap();
            let mut records = Writer::default();
            if unaligned {
                // A 21-bit unabridged record makes every 64-bit field span nine bytes.
                records.bits(3, 3);
                records.vbr(7, 6);
                records.vbr(1, 6);
                records.vbr(0, 6);
            }
            records.bits(2, 3); // DEFINE_ABBREV: [literal 2, array, fixed width].
            records.vbr(3, 5);
            records.bits(1, 1);
            records.vbr(2, 8);
            records.bits(0, 1);
            records.bits(3, 3);
            records.bits(0, 1);
            records.bits(1, 3);
            records.vbr(width as u64, 5);
            records.bits(4, 3);
            records.vbr(4096, 6);
            for i in 0..4096 {
                records.bits((i as u64).wrapping_mul(0x9e3779b97f4a7c15), width);
            }
            records.end();
            file.block(25, &records.bytes);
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

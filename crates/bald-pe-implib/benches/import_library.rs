//! Complete import-library construction and destruction; fixtures/checks are untimed.
use bald_pe_implib::{dll_import_library, import_library, lld_link_import_library};
use bald_pe_write_types::ExportSymbol;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("dll64");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(16384);
    let shape = args.get(3).map(String::as_str).unwrap_or("short");
    let iterations: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(10);
    let exports: Vec<_> = (0..count)
        .map(|i| {
            let name = if shape == "long" {
                format!("{}function_{i:08x}", "Namespace".repeat(24))
            } else if shape == "aliases" {
                format!(
                    "function_{:08x}{}",
                    i / 2,
                    if i % 2 == 0 { "" } else { "@8" }
                )
            } else {
                format!("function_{i:08x}")
            };
            ExportSymbol {
                symbol: if shape == "aliases" {
                    Some(format!("_function_{:08x}@8", i / 2).into())
                } else {
                    (shape == "decorated").then(|| format!("_{name}@8").into())
                },
                name: name.into(),
                ordinal: i as u16,
                explicit_ordinal: i % 3 == 0,
                is_data: i % 7 == 0,
                noname: i % 11 == 0,
                private: i % 13 == 0,
                is_constant: i % 17 == 0,
                forwarder: None,
                renames: None,
            }
        })
        .collect();
    let machine = if mode.ends_with("32") {
        0x14c
    } else if mode.ends_with("arm64") {
        0xaa64
    } else {
        0x8664
    };
    let run = |input: &[ExportSymbol]| {
        if mode.starts_with("dll") {
            dll_import_library(machine, b"example.dll", input)
        } else if mode.starts_with("msvc") {
            lld_link_import_library(machine, b"example.dll", input, false)
        } else if mode.starts_with("mingw") {
            lld_link_import_library(machine, b"example.dll", input, true)
        } else {
            assert!(mode.starts_with("gnu"));
            import_library(machine, b"example.dll", input)
        }
        .unwrap()
    };
    let archive = run(&exports);
    if let Some(path) = args.get(5) {
        std::fs::write(path, &archive).unwrap();
    }
    let fingerprint = archive.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let size = archive.len();
    drop(archive);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run(black_box(&exports)));
    }
    println!(
        "{{\"ns\":{},\"exports\":{count},\"bytes\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

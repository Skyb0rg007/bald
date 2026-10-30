//! Complete map rendering/writing; input cloning and validation are untimed.
use bald_wasm_binary::binary::{section, uint};
use bald_wasm_options::Options;
use bald_wasm_reports::reports::{Location, MapSymbol, map};
use std::{hint::black_box, time::Instant};

fn fixture(count: usize, aliases: usize, shape: &str) -> (Vec<u8>, Vec<MapSymbol>) {
    let mut code = Vec::new();
    uint(&mut code, count as u32);
    for _ in 0..count {
        code.extend_from_slice(&[2, 0, 0x0b]);
    }
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    let mut functions = Vec::new();
    uint(&mut functions, count as u32);
    functions.resize(functions.len() + count, 0);
    section(&mut bytes, 3, &functions);
    section(&mut bytes, 6, &[0]);
    section(&mut bytes, 10, &code);
    section(&mut bytes, 11, &[0]);
    let mut rows = Vec::new();
    for alias in 0..aliases {
        for i in 0..count {
            rows.push(MapSymbol {
                tls_offset: None,
                location: Location::Function(3 + i as u32),
                size: 2,
                name: if shape == "long" {
                    format!("{}symbol_{i}_{alias}", "Namespace".repeat(28))
                } else {
                    format!("symbol_{i}_{alias}")
                },
                source: format!("lib.a(member{}.o)", i % 7),
                input: format!(".text.{i}"),
                input_size: 2,
                input_offset: 0,
                output: "CODE".into(),
            });
        }
    }
    if shape == "mixed" {
        for i in 0..count {
            rows.push(MapSymbol {
                tls_offset: None,
                location: if i % 2 == 0 {
                    Location::Index(i as u64)
                } else {
                    Location::Data {
                        segment: None,
                        offset: 0,
                        address: i as u64 * 16,
                    }
                },
                size: 8,
                name: format!("data_{i}"),
                source: "data.o".into(),
                input: ".bss".into(),
                input_size: 8,
                input_offset: 0,
                output: ".bss".into(),
            });
        }
    }
    if shape == "reverse" {
        rows.reverse();
    }
    (bytes, rows)
}
fn clone_rows(rows: &[MapSymbol]) -> Vec<MapSymbol> {
    rows.iter()
        .map(|r| MapSymbol {
            tls_offset: None,
            location: match r.location {
                Location::Function(i) => Location::Function(i),
                Location::Index(i) => Location::Index(i),
                Location::Data {
                    segment,
                    offset,
                    address,
                } => Location::Data {
                    segment,
                    offset,
                    address,
                },
            },
            size: r.size,
            name: r.name.clone(),
            source: r.source.clone(),
            input: r.input.clone(),
            input_size: r.input_size,
            input_offset: r.input_offset,
            output: r.output.clone(),
        })
        .collect()
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count = args.get(1).map(|a| a.parse().unwrap()).unwrap_or(16384);
    let aliases = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(1);
    let shape = args.get(3).map(String::as_str).unwrap_or("short");
    let iterations = args.get(4).map(|a| a.parse().unwrap()).unwrap_or(5);
    let path = args.get(5).map(String::as_str).unwrap_or("/dev/null");
    let (bytes, rows) = fixture(count, aliases, shape);
    let opts = Options {
        map: (shape != "disabled").then(|| path.into()),
        demangle: false,
        ..Options::default()
    };
    map(&opts, &bytes, 3, clone_rows(&rows)).unwrap();
    let mut ns = 0;
    for _ in 0..iterations {
        let input = clone_rows(&rows);
        let start = Instant::now();
        map(black_box(&opts), black_box(&bytes), 3, black_box(input)).unwrap();
        ns += start.elapsed().as_nanos();
    }
    println!("{{\"ns\":{ns},\"rows\":{}}}", rows.len());
}

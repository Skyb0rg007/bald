//! Parsed-object reporting and complete parse/report calls; setup is untimed.
use bald_wasm_binary::binary::{name, section, uint};
use bald_wasm_options::{Options, trace::Trace};
use bald_wasm_reports::reports::{parse, parsed};
use std::{hint::black_box, sync::Arc, time::Instant};

fn fixture(count: usize, long: bool) -> (Vec<u8>, Vec<String>) {
    let names: Vec<_> = (0..count)
        .map(|i| {
            format!(
                "{}symbol_{i:08x}",
                if long {
                    "Namespace".repeat(28)
                } else {
                    String::new()
                }
            )
        })
        .collect();
    let mut symbols = Vec::new();
    uint(&mut symbols, count as u32);
    let mut functions = Vec::new();
    let mut code = Vec::new();
    let definitions = (0..count).filter(|i| i % 5 != 0).count();
    uint(&mut functions, definitions as u32);
    uint(&mut code, definitions as u32);
    let mut index = 0;
    for (i, label) in names.iter().enumerate() {
        if i % 5 == 0 {
            symbols.push(1);
            uint(&mut symbols, 0x10);
            name(&mut symbols, label);
        } else {
            symbols.push(0);
            uint(&mut symbols, if i % 7 == 0 { 2 } else { 0 });
            uint(&mut symbols, index);
            name(&mut symbols, label);
            uint(&mut functions, 0);
            code.extend_from_slice(&[2, 0, 0x0b]);
            index += 1;
        }
    }
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    section(&mut bytes, 3, &functions);
    section(&mut bytes, 10, &code);
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    section(&mut linking, 8, &symbols);
    section(&mut bytes, 0, &linking);
    (bytes, names)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("report");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(65536);
    let policy = args.get(3).map(String::as_str).unwrap_or("none");
    let iterations: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(100);
    let long = args.get(5).is_some_and(|s| s == "long");
    let (bytes, names) = fixture(count, long);
    let trace = Arc::new(Trace::default());
    let mut opts = Options {
        input_trace: Some(trace.clone()),
        ..Options::default()
    };
    opts.trace = matches!(
        policy,
        "file" | "both" | "file-single" | "lto" | "lto-symbol" | "synthetic" | "synthetic-symbol"
    );
    match policy {
        "miss" => {
            opts.trace_symbols.insert("absent".into());
        }
        "single" | "single-local" | "single-ref" | "file-single" | "lto-symbol"
        | "synthetic-symbol" => {
            let index = match policy {
                "single-local" => 7,
                "single-ref" => 0,
                _ => 1,
            };
            opts.trace_symbols
                .insert(names.get(index).cloned().unwrap_or_else(|| "absent".into()));
        }
        "multi-miss" => {
            opts.trace_symbols
                .extend((0..32).map(|i| format!("missing_{i}")));
        }
        "hit" | "both" => {
            for n in names.iter().take(8) {
                opts.trace_symbols.insert(n.clone());
            }
        }
        "all" => {
            opts.trace_symbols.extend(names.iter().cloned());
        }
        _ => {}
    }
    if args.get(5).is_some_and(|s| s == "oversized") {
        opts.trace_symbols.reserve(65536);
    }
    let file = match policy {
        "lto" | "lto-symbol" => "<LTO object test>",
        "synthetic" | "synthetic-symbol" => "<linker-test>",
        _ => "lib.a(member.o)",
    };
    let quiet = Options::default();
    let object = parse(&quiet, file.into(), &bytes).unwrap();
    let run = || {
        if mode == "parse" {
            black_box(parse(black_box(&opts), file.into(), black_box(&bytes)).unwrap());
        } else {
            assert_eq!(mode, "report");
            parsed(black_box(&opts), black_box(&object));
        }
    };
    run();
    trace.flush();
    let fingerprint = object.symbols.iter().fold(0u64, |h, s| {
        let h = h
            .wrapping_mul(31)
            .wrapping_add(s.index as u64)
            .wrapping_add(s.flags as u64);
        s.name
            .bytes()
            .fold(h, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        run();
        trace.replace(Vec::new());
    }
    println!(
        "{{\"ns\":{},\"symbols\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

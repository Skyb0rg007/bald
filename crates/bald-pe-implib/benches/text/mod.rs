//! Complete definition-file generation and teardown, input setup untimed.
use bald_pe_implib::{definition_file, lld_link_definition_file};
use bald_pe_write_types::{ExportRenames, ExportSymbol};
use std::{hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("lld-4096-long");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let fields: Vec<_> = case.split('-').collect();
    let mode = fields[0];
    let count: usize = fields[1].parse().unwrap();
    let shape = fields[2];
    let exports: Vec<_> = (0..count)
        .map(|i| {
            let name = match shape {
                "long" => format!("{}function_{i:08x}", "Namespace".repeat(24)),
                "unicode" => format!("λ_module_{i:08x}"),
                "empty" => String::new(),
                _ => format!("function_{i:08x}"),
            };
            ExportSymbol {
                symbol: (shape == "flags").then(|| format!("_internal_{i:08x}@8").into()),
                forwarder: (shape == "flags" && i.is_multiple_of(7))
                    .then(|| format!("library.function_{i}").into()),
                renames: (shape == "flags" && i.is_multiple_of(5)).then(|| {
                    Box::new(ExportRenames {
                        export_as: Some(format!("visible_{i:08x}").into()),
                        import_name: None,
                        ..Default::default()
                    })
                }),
                name: name.into(),
                ordinal: [0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, u16::MAX][i % 11],
                explicit_ordinal: i.is_multiple_of(3),
                is_data: shape == "flags" && i.is_multiple_of(2),
                noname: shape == "flags" && i.is_multiple_of(3),
                private: shape == "flags" && i.is_multiple_of(5),
                is_constant: shape == "flags" && i.is_multiple_of(11),
            }
        })
        .collect();
    let run = || match mode {
        "lld" => lld_link_definition_file(black_box(&exports)),
        "gnu32" => definition_file(Some(b"example.dll"), black_box(&exports), Some(true)),
        "gnu64" => definition_file(Some(b"example.dll"), black_box(&exports), Some(false)),
        "plain" => definition_file(None, black_box(&exports), None),
        _ => panic!("unknown mode"),
    };
    let output = run();
    assert!(output.starts_with(if mode.starts_with("gnu") {
        b"LIBRARY example.dll\nEXPORTS\n"
    } else {
        b"EXPORTS\n"
    }));
    assert_eq!(
        output.iter().filter(|&&b| b == b'\n').count(),
        count + if mode.starts_with("gnu") { 2 } else { 1 }
    );
    let bytes = output.len();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(output);
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

//! Complete report generation/writing; rows and file validation are untimed.
use bald_wasm_options::Options;
use bald_wasm_reports::reports::extracted;
use std::{hint::black_box, time::Instant};

fn fixture(count: usize, shape: &str) -> Vec<(String, String, String)> {
    (0..count)
        .map(|i| {
            let (mut reference, mut member, mut symbol) = (
                format!("input{}.o", i % 7),
                format!("lib.a(member{i}.o)"),
                format!("symbol_{i:08x}"),
            );
            match shape {
                "identity" | "longidentity" => {
                    reference = format!("refs.a(at {}:input{}.o)", i * 64 + 8, i % 7);
                    member = format!("lib.a(at {}:member{i}.o)", i * 64 + 8);
                }
                "unicode" => {
                    reference = format!("引用.a(at 42:成员{i}.o)");
                    member = format!("库.a(at 128:成员{i}.o)");
                    symbol = format!("符号_{i}");
                }
                "empty" => {
                    reference.clear();
                    member.clear();
                    symbol.clear();
                }
                "raw" => {
                    reference = "first\tpart\n".into();
                    member = "archive\0end".into();
                    symbol = "symbol\0\t\n".into();
                }
                "malformed" => {
                    reference = "ref(at x:member)".into();
                    member = format!("lib(at :a)(at {i}x:b)");
                }
                "nested" => {
                    reference = format!("refs(at invalid(at {i}:input.o))");
                    member = format!("lib(at {i}:member(at 7:x).o)");
                }
                _ => {}
            }
            if matches!(shape, "long" | "longidentity") {
                let prefix = "Namespace".repeat(28);
                reference.insert_str(0, &prefix);
                member.insert_str(0, &prefix);
                symbol.insert_str(0, &prefix);
            }
            (reference, member, symbol)
        })
        .collect()
}
#[inline(never)]
fn run(opts: &Options, rows: &[(String, String, String)]) {
    extracted(black_box(opts), black_box(rows)).unwrap();
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|a| a.parse().unwrap()).unwrap_or(65536);
    let shape = args.get(2).map(String::as_str).unwrap_or("identity");
    let iterations: usize = args.get(3).map(|a| a.parse().unwrap()).unwrap_or(5);
    let rows = fixture(count, shape);
    let validation =
        std::env::temp_dir().join(format!("bald-extraction-bench-{}", std::process::id()));
    let mut opts = Options {
        why_extract: (shape != "disabled").then(|| validation.clone()),
        ..Options::default()
    };
    run(&opts, &rows);
    let bytes = if shape == "disabled" {
        Vec::new()
    } else {
        let bytes = std::fs::read(&validation).unwrap();
        std::fs::remove_file(&validation).unwrap();
        bytes
    };
    if let Some(path) = args.get(4) {
        std::fs::write(path, &bytes).unwrap();
    }
    let fingerprint = bytes
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    opts.why_extract = (shape != "disabled").then(|| "/dev/null".into());
    let start = Instant::now();
    for _ in 0..iterations {
        run(&opts, &rows);
    }
    println!(
        "{{\"ns\":{},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}

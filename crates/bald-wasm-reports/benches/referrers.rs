//! Indexing and cached provenance lookup; symbol/file construction is untimed.
use bald_wasm_options::Options;
use bald_wasm_reports::reports::{Bitcode, Referrers};
use std::{borrow::Cow, hint::black_box, time::Instant};

#[inline(never)]
fn build(inputs: &[Bitcode<'_, '_>], opts: &Options, symbol: &str) -> String {
    Referrers::default().first(&[], &[], black_box(inputs), &[], opts, symbol)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let files: usize = args[1].parse().unwrap();
    let count: usize = args[2].parse().unwrap();
    let shape = args[3].as_str();
    let iterations: usize = args[4].parse().unwrap();
    let mode = args.get(5).map(String::as_str).unwrap_or("build");
    let names: Vec<_> = (0..files)
        .map(|i| {
            format!(
                "{}input-{i}.bc",
                if shape == "long" {
                    "directory/".repeat(30)
                } else {
                    String::new()
                }
            )
        })
        .collect();
    let symbols: Vec<Vec<(Cow<'_, [u8]>, u32)>> = (0..files)
        .map(|fi| {
            (0..count)
                .map(|si| {
                    let si = if shape == "duplicates" { si % 4 } else { si };
                    let fi = if shape == "shared" { 0 } else { fi };
                    let bytes = if shape == "invalid" {
                        vec![0xff, (si % 256) as u8]
                    } else {
                        format!("symbol_{fi:08x}_{si:08x}").into_bytes()
                    };
                    (
                        Cow::Owned(bytes),
                        if shape == "defined" {
                            0x100
                        } else if shape == "filtered" && si % 8 != 0 {
                            0x500
                        } else {
                            0x400
                        },
                    )
                })
                .collect()
        })
        .collect();
    let inputs: Vec<_> = names
        .iter()
        .zip(&symbols)
        .map(|(n, s)| (n.as_str(), s.as_slice()))
        .collect();
    let opts = Options::default();
    let queries = [
        "symbol_00000000_00000000".to_owned(),
        format!(
            "symbol_{:08x}_{:08x}",
            files.saturating_sub(1),
            count.saturating_sub(1)
        ),
        "absent".to_owned(),
        "\u{fffd}\0".to_owned(),
    ];
    let mut cached = Referrers::default();
    let outputs: Vec<_> = queries
        .iter()
        .map(|q| cached.first(&[], &[], &inputs, &[], &opts, q))
        .collect();
    if let Some(path) = args.get(6) {
        std::fs::write(path, outputs.join("\n")).unwrap();
    }
    let fingerprint = outputs
        .iter()
        .flat_map(|s| s.bytes())
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for i in 0..iterations {
        let query = black_box(&queries[i % queries.len()]);
        if mode == "cached" {
            black_box(cached.first(&[], &[], black_box(&inputs), &[], &opts, query));
        } else {
            black_box(build(&inputs, &opts, query));
        }
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

//! Complete PE import planning and plan destruction; inputs/wire checks are untimed.
use bald_pe_import::{Needed, delay, plan, plan_mixed, write};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("normal64");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(16384);
    let shape = args.get(3).map(String::as_str).unwrap_or("shared");
    let iterations: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(10);
    let needed: Vec<_> = (0..count)
        .map(|i| {
            let dll = match shape {
                "single" => 0,
                "unique" => i,
                _ => i % 64,
            };
            Needed {
                dll: format!("library_{dll:08x}.dll").into(),
                symbol: format!(
                    "__imp_symbol_{:08x}",
                    if shape == "ties" { i % 31 } else { i }
                )
                .into(),
                name: if i % 7 == 0 {
                    String::new().into()
                } else if shape == "long" {
                    format!("{}function_{i:08x}", "Namespace".repeat(24)).into()
                } else {
                    format!("function_{i:08x}").into()
                },
                hint: i as u16,
                by_ordinal: i % 7 == 0,
            }
        })
        .collect();
    let fingerprint = if mode.starts_with("delay") {
        let p = delay::plan(&needed, mode == "delayarm64", mode == "delayi386").unwrap();
        let out = delay::write(
            &p,
            (0x1000, 0x1000000),
            0x2000000,
            0x3000000,
            0x10000000,
            0x4000000,
        )
        .unwrap();
        let mut h = p.size ^ p.text_size ^ p.writable_size;
        for bytes in [&out.data, &out.writable, &out.text, &out.pdata, &out.xdata] {
            for &b in bytes {
                h = h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b));
            }
        }
        h
    } else {
        let p = if mode == "mixed64" {
            plan_mixed(&needed, 0x100, 0x1000000, 0x2000000, 8).unwrap()
        } else {
            plan(&needed, if mode == "normal32" { 4 } else { 8 }).unwrap()
        };
        write(&p, 0x1000).unwrap().iter().fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        })
    };
    let start = Instant::now();
    for _ in 0..iterations {
        let input = black_box(&needed);
        if mode.starts_with("delay") {
            black_box(delay::plan(input, mode == "delayarm64", mode == "delayi386").unwrap());
        } else if mode == "mixed64" {
            black_box(plan_mixed(input, 0x100, 0x1000000, 0x2000000, 8).unwrap());
        } else {
            black_box(plan(input, if mode == "normal32" { 4 } else { 8 }).unwrap());
        }
    }
    println!(
        "{{\"ns\":{},\"imports\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

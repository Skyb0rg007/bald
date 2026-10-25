use bald_pe_export_request::{ExportRequest, parse_export};
use bald_pe_write_exports::{ExportOptions, ExportPlan, plan};
use bald_pe_write_types::StdcallExports;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn requests(count: usize, length: usize, shape: &str) -> Vec<ExportRequest> {
    (0..count)
        .map(|i| {
            let distinct = if shape == "unique" { i } else { i / 8 };
            let name = format!("s{distinct:08}_{}", "x".repeat(length - 10));
            let spec = if shape == "aliases" {
                let variant = i % 4;
                format!("{name}=target_{variant},EXPORTAS,listed_{distinct:08}_{variant}")
            } else {
                name
            };
            parse_export(spec.as_bytes(), "bench").unwrap()
        })
        .collect()
}

fn fingerprint(plan: &ExportPlan) -> u64 {
    let mut hash = 0u64;
    for entry in &plan.requests {
        for byte in entry.name.iter().chain(entry.target.iter()).copied() {
            hash = hash.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
        hash = hash.wrapping_mul(31).wrapping_add(u64::from(entry.ordinal));
    }
    for warning in &plan.warnings {
        for byte in warning.bytes() {
            hash = hash.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
    }
    hash
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("plan-gnu-unique-16384-192");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(2);
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[3].parse().unwrap();
    let length: usize = parts[4].parse().unwrap();
    let mut input = requests(count, length, parts[2]);
    if parts.get(5) == Some(&"shuffled") {
        let mut state = 0x123456789abcdef0u64;
        for i in (1..input.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            input.swap(i, state as usize % (i + 1));
        }
    }
    let command_line: Vec<_> = input.iter().take(count / 2).cloned().collect();
    let commons = FxHashMap::default();
    let opts = ExportOptions {
        requests: &command_line,
        all_symbols: false,
        filter: Default::default(),
        dll_name: b"audit.dll",
        stdcall: StdcallExports {
            msvc: parts[1] == "msvc",
            ..Default::default()
        },
    };
    let run = |input| plan(&[], &[], &commons, opts, false, input, parts[0] == "merge").unwrap();
    let result = run(input.clone());
    let fingerprint = fingerprint(&result);
    let assigned = result.requests.len();
    let size = result.edata.as_ref().map_or(0, |edata| edata.size);
    drop(result);
    // plan consumes requests. Build every input before starting the timer so
    // the comparison includes merging/planning/destruction, not input cloning.
    let inputs: Vec<_> = (0..iterations).map(|_| input.clone()).collect();
    let start = Instant::now();
    for input in inputs {
        black_box(run(black_box(input)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"assigned\":{assigned},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

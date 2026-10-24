//! Time complete DBI construction, including module and file tables and destruction.
use bald_pdb_dbi::{DbiExtra, DbiModule, dbi_stream};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if shape == "long" {
        "directory/".repeat(25)
    } else {
        "src/".to_owned()
    };
    let names: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("{prefix}module{i:08}.obj"),
                format!("{prefix}object{i:08}.obj"),
            )
        })
        .collect();
    let sources: Vec<Vec<String>> = (0..count)
        .map(|i| match shape {
            "files" | "fileslong" => (0..32)
                .map(|j| {
                    format!(
                        "{}src/unit{i:08}/header{j:03}.h",
                        if shape == "fileslong" {
                            "directory/".repeat(25)
                        } else {
                            String::new()
                        }
                    )
                })
                .collect(),
            "shared" | "sharedlong" => (0..32)
                .map(|j| {
                    format!(
                        "{}include/header{j:03}.h",
                        if shape == "sharedlong" {
                            "directory/".repeat(25)
                        } else {
                            String::new()
                        }
                    )
                })
                .collect(),
            "single" => vec![format!("src/unit{i:08}.cpp")],
            _ => Vec::new(),
        })
        .collect();
    let modules: Vec<_> = names
        .iter()
        .zip(&sources)
        .enumerate()
        .map(|(i, ((m, o), s))| DbiModule {
            module_name: m,
            obj_name: o,
            stream: Some((i + 10) as u16),
            symbols_size: i as u32 * 17,
            c13_size: i as u32 * 19,
            sources: s,
            first: Some([0xa5; 28]),
            ec_name: 0,
        })
        .collect();
    let extra = DbiExtra {
        global_index: 4,
        section_contributions: vec![0x3c; 128],
        section_map: vec![0x5a; 128],
        linker_pdb: None,
        new_fpo: Some(17),
        old_fpo: Some(18),
    };
    let output = dbi_stream(0x8664, &modules, &extra).unwrap();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for _ in 0..3 {
        black_box(dbi_stream(0x8664, &modules, &extra).unwrap());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(dbi_stream(0x8664, black_box(&modules), &extra).unwrap());
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
        start.elapsed().as_nanos()
    );
}

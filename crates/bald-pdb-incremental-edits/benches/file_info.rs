//! Time a public file-table update; DBI construction and cloning are untimed.
use bald_pdb_dbi::{DbiExtra, DbiModule, dbi_stream};
use bald_pdb_incremental_edits::modules::{add_file_info, add_modules, replace_file_info};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let per: usize = fields[1].parse().unwrap();
    let keys: usize = fields[2].parse().unwrap();
    let long = fields[3] == "long";
    let mode = fields[4];
    let iterations: usize = args[2].parse().unwrap();
    let prefix = if long {
        "directory/".repeat(25)
    } else {
        "include/".to_owned()
    };
    let sources: Vec<Vec<String>> = (0..count)
        .map(|i| {
            (0..per)
                .map(|j| {
                    let index = (i * per + j) % keys;
                    format!("{prefix}header{index:08}.h")
                })
                .collect()
        })
        .collect();
    let modules: Vec<_> = sources
        .iter()
        .map(|s| DbiModule {
            module_name: "old.obj",
            obj_name: "old.obj",
            stream: None,
            symbols_size: 0,
            c13_size: 0,
            sources: s,
            first: None,
            ec_name: 0,
        })
        .collect();
    let extra = DbiExtra {
        global_index: 4,
        section_contributions: vec![],
        section_map: vec![],
        linker_pdb: None,
        new_fpo: None,
        old_fpo: None,
    };
    let mut fixture = dbi_stream(0x8664, &modules, &extra).unwrap();
    let changed = vec![
        format!("{prefix}header00000000.h"),
        format!("{prefix}added.cpp"),
    ];
    if mode == "add" {
        add_modules(&mut fixture, &[(("new.obj", "new.obj"), u16::MAX, 2)]).unwrap();
    }
    let update = |dbi: &mut Vec<u8>| {
        if mode == "add" {
            add_file_info(dbi, &[changed.as_slice()], false).unwrap();
        } else if mode == "replace" {
            replace_file_info(dbi, &[(0, changed.as_slice())]).unwrap();
        } else {
            replace_file_info(dbi, &[(0, sources[0].as_slice())]).unwrap();
        }
    };
    let mut output = fixture.clone();
    update(&mut output);
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for _ in 0..3 {
        let mut out = fixture.clone();
        update(&mut out);
        black_box(out);
    }
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let mut out = fixture.clone();
        let start = Instant::now();
        update(black_box(&mut out));
        elapsed += start.elapsed();
        black_box(out);
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
        elapsed.as_nanos()
    );
}

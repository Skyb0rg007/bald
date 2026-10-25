use bald_pdb_incremental_linker::{LinkerEdits, NewThunk, modules::existing_thunks};
use bald_pdb_model::ImportThunk;
use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn module(dbi: &mut Vec<u8>, name: &str, stream: u16) {
    let at = dbi.len();
    dbi.resize(at + 64, 0);
    dbi[at + 34..at + 36].copy_from_slice(&stream.to_le_bytes());
    dbi[at + 36..at + 40].copy_from_slice(&4u32.to_le_bytes());
    dbi.extend_from_slice(name.as_bytes());
    dbi.extend_from_slice(b"\0lib.lib\0");
    dbi.resize(dbi.len().next_multiple_of(4), 0);
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let objects: usize = args[1].parse().unwrap();
    let count: usize = args[2].parse().unwrap();
    let dlls: usize = args[3].parse().unwrap();
    let shape = &args[4];
    let iterations: usize = args[5].parse().unwrap();
    let mut dbi = vec![0; 64];
    for i in 0..objects {
        module(&mut dbi, &format!("object_{i:06}.obj"), u16::MAX);
    }
    let mut streams = BTreeMap::new();
    if shape != "new" {
        for i in 0..dlls {
            module(
                &mut dbi,
                &format!("Import:module_{i:04}.dll"),
                (i + 1) as u16,
            );
            streams.insert(i + 1, vec![4, 0, 0, 0, 0, 0, 0, 0]);
        }
    }
    let size = (dbi.len() - 64) as u32;
    dbi[24..28].copy_from_slice(&size.to_le_bytes());
    let edits = LinkerEdits {
        machine: 0x8664,
        thunks: (0..count)
            .map(|i| {
                let index = if shape == "mixed" {
                    i % (2 * dlls)
                } else {
                    i % dlls
                };
                NewThunk {
                    dll: format!(
                        "{}_{index:04}.{}",
                        if i % 2 == 0 { "MODULE" } else { "module" },
                        if i % 3 == 0 { "DLL" } else { "dll" }
                    ),
                    library: format!("library_{index}.lib"),
                    thunk: ImportThunk {
                        name: format!("function_{i}").into_bytes(),
                        section: 1,
                        offset: (i * 8) as u32,
                        size: 6,
                    },
                    characteristics: 0x6000_0020,
                }
            })
            .collect(),
        ..LinkerEdits::default()
    };
    let image = build_msf(&[]).unwrap();
    let reader = Reader::new(&image).unwrap();
    let run = || {
        let mut dbi = dbi.clone();
        let mut streams = streams.clone();
        let new = existing_thunks(&reader, &mut dbi, black_box(&edits), &mut streams).unwrap();
        (dbi, streams, new)
    };
    let (changed, updated, new) = run();
    let records = new.records(dlls + 1).unwrap();
    let mut fingerprint = 0u64;
    for byte in changed.iter().chain(updated.values().flatten()) {
        fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(*byte));
    }
    for ((name, library), stream, _) in &records {
        for byte in name.bytes().chain(library.bytes()) {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
        fingerprint ^= u64::from(*stream);
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"new_records\":{},\"updated_streams\":{}}}",
        start.elapsed().as_nanos(),
        records.len(),
        updated.len()
    );
}

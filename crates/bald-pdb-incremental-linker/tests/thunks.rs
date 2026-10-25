#[allow(dead_code)]
mod thunks_reference;

use bald_pdb_incremental_edits::modules::add_modules;
use bald_pdb_incremental_linker::{LinkerEdits, NewThunk, modules::existing_thunks};
use bald_pdb_model::ImportThunk;
use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf;
use std::collections::BTreeMap;

fn module(dbi: &mut Vec<u8>, name: &str, stream: u16) {
    let at = dbi.len();
    dbi.resize(at + 64, 0);
    dbi[at + 34..at + 36].copy_from_slice(&stream.to_le_bytes());
    dbi[at + 36..at + 40].copy_from_slice(&4u32.to_le_bytes());
    dbi.extend_from_slice(name.as_bytes());
    dbi.extend_from_slice(b"\0library.lib\0");
    dbi.resize(dbi.len().next_multiple_of(4), 0);
}

#[test]
fn indexed_thunks_match_sequential_dbi_and_stream_bytes_across_case_and_duplicates() {
    let image = build_msf(&[]).unwrap();
    let reader = Reader::new(&image).unwrap();
    for objects in [0, 32, 128] {
        for count in [0, 1, 16, 17, 128, 512] {
            for dlls in [1, 8, 64] {
                let mut dbi = vec![0; 64];
                for i in 0..objects {
                    module(&mut dbi, &format!("object_{i}.obj"), u16::MAX);
                }
                let mut streams = BTreeMap::new();
                // Case-insensitive duplicates choose the first DBI module.
                for (i, name) in [
                    "IMPORT:MODULE_0000.DLL",
                    "Import:module_0000.dll",
                    "Import:ä.dll",
                    "Import:Ä.dll",
                ]
                .iter()
                .enumerate()
                {
                    module(&mut dbi, name, (i + 1) as u16);
                    streams.insert(i + 1, vec![4, 0, 0, 0, 0xde, 0xad, i as u8, 0xef]);
                }
                let size = (dbi.len() - 64) as u32;
                dbi[24..28].copy_from_slice(&size.to_le_bytes());
                let edits = LinkerEdits {
                    machine: 0x8664,
                    thunks: (0..count)
                        .map(|i| {
                            let index = i % dlls;
                            NewThunk {
                                dll: if i % 11 == 0 {
                                    "ä.dll".into()
                                } else if i % 13 == 0 {
                                    "Ä.dll".into()
                                } else {
                                    format!(
                                        "{}_{index:04}.{}",
                                        if i % 2 == 0 { "MODULE" } else { "module" },
                                        if i % 3 == 0 { "DLL" } else { "dll" }
                                    )
                                },
                                library: format!("library_{i}.lib"),
                                thunk: ImportThunk {
                                    name: format!("thunk_{i}").into_bytes(),
                                    section: 1,
                                    offset: (i * 16) as u32,
                                    size: 6,
                                },
                                characteristics: 0x6000_0020 | i as u32,
                            }
                        })
                        .collect(),
                    ..LinkerEdits::default()
                };
                let mut expected_dbi = dbi.clone();
                let mut expected_streams = streams.clone();
                let expected = thunks_reference::existing_thunks(
                    &reader,
                    &mut expected_dbi,
                    &edits,
                    &mut expected_streams,
                )
                .unwrap();
                let actual = existing_thunks(&reader, &mut dbi, &edits, &mut streams).unwrap();
                assert_eq!(actual.is_empty(), expected.is_empty());
                assert_eq!(dbi, expected_dbi);
                assert_eq!(streams, expected_streams);
                assert_eq!(actual.records(5).unwrap(), expected.records(5).unwrap());
                add_modules(&mut dbi, &actual.records(5).unwrap()).unwrap();
                add_modules(&mut expected_dbi, &expected.records(5).unwrap()).unwrap();
                actual.write(&mut dbi, &mut streams, 5, &edits).unwrap();
                expected
                    .write(&mut expected_dbi, &mut expected_streams, 5, &edits)
                    .unwrap();
                assert_eq!(
                    dbi, expected_dbi,
                    "objects={objects} count={count} dlls={dlls}"
                );
                assert_eq!(
                    streams, expected_streams,
                    "objects={objects} count={count} dlls={dlls}"
                );
            }
        }
    }
}

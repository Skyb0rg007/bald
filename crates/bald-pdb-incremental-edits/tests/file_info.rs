use bald_pdb_dbi::{DbiExtra, DbiModule, dbi_stream};
use bald_pdb_incremental_edits::modules::{add_file_info, add_modules, replace_file_info};

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}
fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}
fn info_start(dbi: &[u8]) -> usize {
    64 + u32_at(dbi, 24) + u32_at(dbi, 28) + u32_at(dbi, 32)
}
fn table(counts: &[u16], offsets: &[u32], pool: &[u8], unique: u16) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [counts.len() as u16, unique] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    for i in 0..counts.len() {
        bytes.extend_from_slice(&(i as u16).to_le_bytes());
    }
    for count in counts {
        bytes.extend_from_slice(&count.to_le_bytes());
    }
    for offset in offsets {
        bytes.extend_from_slice(&offset.to_le_bytes());
    }
    bytes.extend_from_slice(pool);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}
fn replace_table(dbi: &mut Vec<u8>, bytes: Vec<u8>) {
    let start = info_start(dbi);
    let length = u32_at(dbi, 36);
    put32(dbi, 36, bytes.len());
    dbi.splice(start..start + length, bytes);
}
fn fixture(
    linker: bool,
    late_wins: bool,
    invalid_utf8: bool,
) -> (Vec<u8>, Vec<u16>, Vec<u32>, Vec<u8>, u32) {
    let sources = vec!["dup.h".to_owned(), "dup.h".to_owned(), "other.h".to_owned()];
    let mut modules = vec![DbiModule {
        module_name: "old.obj",
        obj_name: "old.obj",
        stream: None,
        symbols_size: 0,
        c13_size: 0,
        sources: &sources,
        first: None,
        ec_name: 0,
    }];
    if linker {
        modules.push(DbiModule {
            module_name: "* Linker *",
            obj_name: "",
            stream: None,
            symbols_size: 0,
            c13_size: 0,
            sources: &[],
            first: None,
            ec_name: 0,
        });
    }
    let extra = DbiExtra {
        global_index: 4,
        section_contributions: vec![0x3c; 28],
        section_map: vec![0x5a; 24],
        linker_pdb: Some("out.pdb"),
        old_fpo: None,
        new_fpo: None,
    };
    let mut dbi = dbi_stream(0x8664, &modules, &extra).unwrap();
    let mut counts = vec![3];
    if linker {
        counts.push(0);
    }
    let mut pool = b"dup.h\0other.h\0\0\0dup.h\0".to_vec();
    if invalid_utf8 {
        pool[6] = 0xff;
    }
    let offsets = if late_wins {
        vec![0, 16, 6]
    } else {
        vec![16, 0, 6]
    };
    let selected = if late_wins { 16 } else { 0 };
    replace_table(&mut dbi, table(&counts, &offsets, &pool, 2));
    (dbi, counts, offsets, pool, selected)
}

#[test]
fn file_updates_preserve_last_duplicate_offsets_and_raw_names() {
    for linker in [false, true] {
        for late_wins in [false, true] {
            for invalid_utf8 in [false, true] {
                for added in ["added.cpp", "", "目录/源.h"] {
                    for append in [false, true] {
                        let (mut dbi, mut counts, mut offsets, mut pool, selected) =
                            fixture(linker, late_wins, invalid_utf8);
                        let changed = vec!["dup.h".to_owned(), added.to_owned()];
                        if append {
                            add_modules(&mut dbi, &[(("new.obj", "new.obj"), u16::MAX, 2)])
                                .unwrap();
                        }
                        let mut expected = dbi.clone();
                        let added_offset = pool.len() as u32;
                        pool.extend_from_slice(added.as_bytes());
                        pool.push(0);
                        if append {
                            let at = counts.len() - usize::from(linker);
                            counts.insert(at, 2);
                            offsets.extend([selected, added_offset]);
                            add_file_info(&mut dbi, &[changed.as_slice()], linker).unwrap();
                        } else {
                            counts[0] = 2;
                            offsets.splice(..3, [selected, added_offset]);
                            expected[64 + 48..64 + 50].copy_from_slice(&2u16.to_le_bytes());
                            replace_file_info(&mut dbi, &[(0, changed.as_slice())]).unwrap();
                        }
                        replace_table(&mut expected, table(&counts, &offsets, &pool, 3));
                        assert_eq!(
                            dbi, expected,
                            "linker={linker} late={late_wins} raw={invalid_utf8} append={append} added={added}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn identical_sources_keep_duplicate_storage_untouched() {
    for linker in [false, true] {
        for late_wins in [false, true] {
            let (mut dbi, _, _, _, _) = fixture(linker, late_wins, false);
            let expected = dbi.clone();
            let same = vec!["dup.h".to_owned(), "dup.h".to_owned(), "other.h".to_owned()];
            replace_file_info(&mut dbi, &[(0, same.as_slice())]).unwrap();
            assert_eq!(dbi, expected);
        }
    }
}

#[test]
fn malformed_file_names_fail_before_mutating_the_dbi() {
    for invalid_offset in [u32::MAX, 22] {
        let (mut dbi, _, _, _, _) = fixture(false, true, false);
        let start = info_start(&dbi);
        put32(&mut dbi, start + 8, invalid_offset as usize);
        if invalid_offset == 22 {
            let length = u32_at(&dbi, 36);
            dbi[start + length - 2..start + length].fill(0xff);
        }
        let expected = dbi.clone();
        assert!(add_file_info(&mut dbi, &[], false).is_err());
        assert_eq!(dbi, expected);
    }
}

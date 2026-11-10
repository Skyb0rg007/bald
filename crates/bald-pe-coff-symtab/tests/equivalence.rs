mod reference;

use bald_coff::CoffObject;
use bald_pe_coff_symtab::{Inputs, append};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, OutSec, Placement};
use bald_pe_write_types::OutputSectionId;
use rustc_hash::FxHashMap;

// Real parsed records exercise named input symbols as well as synthetic ones.
fn object_bytes(names: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0; 60];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&60u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&(names.len() as u32).to_le_bytes());
    bytes[20..25].copy_from_slice(b".text");
    bytes[56..60].copy_from_slice(&0x60000020u32.to_le_bytes());
    let mut strings = vec![0; 4];
    for (i, name) in names.iter().enumerate() {
        let mut record = [0; 18];
        record[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        strings.extend_from_slice(name);
        strings.push(0);
        let section = if i % 3 == 0 { 0i16 } else { 1 };
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[14..16].copy_from_slice(&0x20u16.to_le_bytes());
        record[16] = [2, 3, 105, 2][i % 4];
        bytes.extend_from_slice(&record);
    }
    let size = strings.len() as u32;
    strings[..4].copy_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&strings);
    bytes
}

fn records(bytes: &[u8]) -> Vec<(Vec<u8>, u32, i16, u16, u8)> {
    let pe = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
    let at = u32::from_le_bytes(bytes[pe + 12..pe + 16].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(bytes[pe + 16..pe + 20].try_into().unwrap()) as usize;
    let strings = at + count * 18;
    bytes[at..strings]
        .as_chunks::<18>()
        .0
        .iter()
        .take(20)
        .map(|record| {
            let name = if record[..4] == [0; 4] {
                let offset = strings + u32::from_le_bytes(record[4..8].try_into().unwrap()) as usize;
                let tail = &bytes[offset..];
                tail[..tail.iter().position(|b| *b == 0).unwrap()].to_vec()
            } else {
                record[..8].split(|b| *b == 0).next().unwrap().to_vec()
            };
            (
                name,
                u32::from_le_bytes(record[8..12].try_into().unwrap()),
                i16::from_le_bytes(record[12..14].try_into().unwrap()),
                u16::from_le_bytes(record[14..16].try_into().unwrap()),
                record[16],
            )
        })
        .collect()
}

fn compare(count: usize, seed: usize, retain_every: usize, flags: impl IntoIterator<Item = u16>) {
    let names: Vec<_> = (0..count)
        .map(|i| {
            let index = i.wrapping_mul(4051).wrapping_add(seed) % count;
            let name = match index % 5 {
                0 => format!("S{index:05}"),
                1 => format!("__imp_S{:05}", index - 1),
                _ => format!("S{index:05}{}", "x".repeat((seed * 13 + index) % 300)),
            };
            let mut bytes = name.into_bytes();
            if index.is_multiple_of(11) {
                bytes.push(0xff);
            }
            bytes
        })
        .collect();
    let bytes = object_bytes(&names);
    // Resolver sources must refer to existing, defined input records.
    let objects = [CoffObject::parse("fixture.obj", &bytes).unwrap(), CoffObject::parse("second.obj", &bytes).unwrap()];
    let first = OutputSectionId::from_usize_unchecked(0);
    let second = OutputSectionId::from_usize_unchecked(1);
    let sections = [
        OutSec {
            name: b".long.text.section".to_vec(),
            chars: 0x60000020,
            align: 16,
            size: 1_000_000,
            rva: 0x1000,
            file_off: 0x200,
            has_raw: true,
            initialized_size: None,
        },
        OutSec {
            name: b".debug_info".to_vec(),
            chars: 0x42000040,
            align: 1,
            size: 1_000_000,
            rva: 0x20_0000,
            file_off: 0x400,
            has_raw: true,
            initialized_size: None,
        },
    ];
    let mut groups = vec![Vec::new()];
    let mut absolutes = FxHashMap::default();
    let mut thunks = FxHashMap::<bstr::BString, u64>::default();
    let mut slots = FxHashMap::<bstr::BString, u64>::default();
    for (i, name) in names.iter().enumerate() {
        let rva = 0x1000 + i as u64;
        let def = match (i + seed) % 6 {
            0 => Some(Def::synthetic(rva, first)),
            1 => Some(Def::synthetic(rva, first)),
            2 if objects[1].symbols[i].section_number > 0 => Some(Def::from_input(rva, first, 1, i)),
            2 => Some(Def::synthetic(rva, first)),
            3 => Some(Def::synthetic(0x20_0000 + i as u64, second)),
            4 if objects[0].symbols[i].section_number > 0 => Some(Def::from_input(rva, first, 0, i)),
            4 => Some(Def::synthetic(rva, first)),
            _ => None,
        };
        if let Some(def) = def {
            groups[0].push((name.as_slice(), def));
        }
        // Overlap the sources deliberately, including absolute/import-slot
        // names with different values. Tuple ordering decides the survivor.
        absolutes.insert(name.as_slice(), i as u64 * 7);
        if let Ok(name) = std::str::from_utf8(name) {
            if i % 2 == 0 {
                thunks.insert(name.to_owned().into(), rva);
            }
            if i % 3 == 0 {
                slots.insert(name.to_owned().into(), rva);
            }
        }
    }
    let definitions = NameMap::from_groups(&groups, |_, _| {});
    let retain: Vec<_> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| retain_every != 0 && i % retain_every == 0)
        .map(|(_, name)| name.clone())
        .collect();
    let placements = [
        vec![Placement { out: first, ..Placement::default() }],
        vec![Placement { out: first, ..Placement::default() }],
    ];
    let local_rvas =
        [0, 1].map(|_| (0..count).map(|i| if i % 7 == 0 { u64::MAX } else { 0x1000 + i as u64 }).collect());
    for flags in flags {
        let inputs = Inputs {
            objects: &objects,
            placements: &placements,
            outsecs: &sections,
            order: &[second, first],
            section_numbers: &[if flags & 128 == 0 { 2 } else { 0 }, 1],
            local_rvas: &local_rvas,
            definitions: &definitions,
            absolutes: &absolutes,
            unresolved: &rustc_hash::FxHashSet::default(),
            import_slots: &slots,
            import_thunks: &thunks,
            range_thunks: &FxHashMap::default(),
            symbols: flags & 1 != 0,
            tail_merge_strings: false,
            alias_publics: &[],
            referenced_only: flags & 2 != 0,
            discardable_long_names: flags & 4 != 0,
            warn_long_names: flags & 8 != 0,
            short_names: Some(flags & 16 != 0),
            discard_locals: flags & 32 != 0,
            retain: (flags & 64 != 0).then_some(retain.as_slice()),
        };
        let mut actual = vec![0xab; 0x204];
        actual[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        actual[0x94..0x96].copy_from_slice(&0u16.to_le_bytes());
        let mut expected = actual.clone();
        let mut actual_warnings = vec!["earlier warning".to_owned()];
        let mut expected_warnings = actual_warnings.clone();
        append(&mut actual, &inputs, &mut actual_warnings);
        reference::append(&mut expected, &inputs, &mut expected_warnings);
        if actual != expected && count <= 17 {
            eprintln!("actual records {:?}\nexpected records {:?}", records(&actual), records(&expected));
        }
        assert!(
            actual == expected,
            "count={count} seed={seed} flags={flags}; first differing byte {:?}; lengths {} / {}",
            actual.iter().zip(&expected).position(|(a, b)| a != b),
            actual.len(),
            expected.len()
        );
        assert_eq!(actual_warnings, expected_warnings);
    }
}

#[test]
fn all_symbol_and_section_filters_match_reference_bytes() {
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            for count in [0, 1, 2, 17, 64] {
                for seed in 0..4 {
                    compare(count, seed, 2, 0..256);
                }
            }
        });
    }
}

#[test]
fn sharded_definitions_match_reference_bytes() {
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            compare(17000, 7, 2, [1, 3, 65, 67, 129, 131]);
        });
    }
}

#[test]
fn sparse_empty_and_complete_retention_preserve_duplicate_survivors() {
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            for count in [17, 257, 17000] {
                for retain_every in [0, 1, 3, 4, 5, 97] {
                    compare(count, 11, retain_every, [65, 67, 193, 195]);
                }
            }
        });
    }
}

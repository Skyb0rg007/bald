use super::{Discovery, Strings, discover};
use bald_binary_read::endian::Endian;
use bald_output_gdb_symbols::units::{EncodedUnits, Units};
use bald_output_gdb_units::{DebugSections, units};
use std::collections::BTreeMap;

fn word(bytes: &mut Vec<u8>, value: u64, width: usize, endian: Endian) {
    match endian {
        Endian::Little => bytes.extend_from_slice(&value.to_le_bytes()[..width]),
        Endian::Big => bytes.extend_from_slice(&value.to_be_bytes()[8 - width..]),
    }
}

fn fixture(version: u16, wide: bool, endian: Endian) -> (Vec<u8>, Vec<u8>, usize) {
    let width = if wide { 8 } else { 4 };
    let mut body = Vec::new();
    word(&mut body, u64::from(version), 2, endian);
    if version == 5 {
        body.extend([1, 8]);
        word(&mut body, 0, width, endian);
    } else {
        word(&mut body, 0, width, endian);
        body.push(8);
    }
    body.push(1); // Rust compile unit.
    word(&mut body, 0x1c, 2, endian);
    body.push(2);
    body.extend_from_slice(b"fixture\0");
    body.push(3);
    body.extend_from_slice(b"Widget\0");
    body.push(5); // Forward reference to a later abstract subprogram.
    let reference = body.len();
    body.extend([0; 4]);
    let target = body.len() + if wide { 12 } else { 4 };
    body.push(4);
    body.extend_from_slice(b"probe\0\x01_Rprobe\0");
    body.push(6);
    body.extend_from_slice(b"STATIC\0\x00");
    body.extend([0, 0]);
    let mut patch = Vec::new();
    word(&mut patch, target as u64, 4, endian);
    body[reference..reference + 4].copy_from_slice(&patch);
    let mut info = Vec::new();
    if wide {
        word(&mut info, u64::from(u32::MAX), 4, endian)
    }
    word(&mut info, body.len() as u64, width, endian);
    let reference = info.len() + reference;
    info.extend(body);
    let abbrev = vec![
        1, 0x11, 1, 0x13, 0x05, 0, 0, // compile unit, language:data2
        2, 0x39, 1, 3, 8, 0, 0, // namespace, name:string
        3, 0x13, 0, 3, 8, 0, 0, // structure type, name:string
        4, 0x2e, 0, 3, 8, 0x3f, 0x0c, 0x6e, 8, 0, 0, // subprogram, name,external,linkage
        5, 0x2e, 0, 0x31, 0x13, 0, 0, // subprogram, abstract_origin:ref4
        6, 0x34, 0, 3, 8, 0x3f, 0x0c, 0, 0, // variable, name,external
        0,
    ];
    (info, abbrev, reference)
}

fn decoded(info: &[u8], abbrev: &[u8], endian: Endian) -> Option<BTreeMap<Vec<u8>, u8>> {
    let sections = DebugSections { endian, info, abbrev, ..DebugSections::default() };
    let missing = units(info, false, endian).unwrap();
    let strings = Strings { strings: &[], offsets: &[], line_strings: &[], lines: &[] };
    let Discovery::Complete(contributions) = discover(&sections, &strings, &missing).unwrap() else {
        return None;
    };
    let mut names = BTreeMap::new();
    for contribution in &contributions {
        let chunks = [
            (&contribution.names[..], Some(contribution.unit_offset)),
            (&contribution.types[..], Some(contribution.unit_offset)),
        ];
        let encoded = EncodedUnits { units: &chunks, endian };
        for index in 0..encoded.count() {
            encoded
                .read(index, |entry| {
                    names.insert(entry.name.to_vec(), entry.flags);
                })
                .unwrap();
        }
    }
    Some(names)
}

#[test]
fn qualified_types_forward_origins_and_visibility_survive_all_encodings() {
    for version in [2, 4, 5] {
        for wide in [false, true] {
            for endian in [Endian::Little, Endian::Big] {
                let (info, abbrev, _) = fixture(version, wide, endian);
                let names = decoded(&info, &abbrev, endian).unwrap();
                assert_eq!(names.get(b"fixture".as_slice()), Some(&0x10));
                for (name, flags) in [
                    (b"fixture::Widget".as_slice(), 0x90),
                    (b"fixture::probe", 0x30),
                    (b"_Rprobe", 0x30),
                    (b"fixture::STATIC", 0xa0),
                ] {
                    assert_eq!(names.get(name), Some(&flags));
                }
                assert_eq!(names.len(), 5);
                for unqualified in [b"Widget".as_slice(), b"probe", b"STATIC"] {
                    assert!(!names.contains_key(unqualified));
                }
            }
        }
    }
}

#[test]
fn main_subprogram_uses_its_resolved_rust_namespace() {
    let (info, mut abbrev, _) = fixture(4, false, Endian::Little);
    let start = abbrev.windows(3).position(|bytes| bytes == [4, 0x2e, 0]).unwrap();
    let end = start + 9; // Before the subprogram's attribute-list terminator.
    abbrev.splice(end..end, [0x6a, 0x19]); // DW_AT_main_subprogram, DW_FORM_flag_present.
    let sections = DebugSections { info: &info, abbrev: &abbrev, ..DebugSections::default() };
    let missing = units(&info, false, Endian::Little).unwrap();
    let strings = Strings { strings: &[], offsets: &[], line_strings: &[], lines: &[] };
    let Discovery::Complete(contributions) = discover(&sections, &strings, &missing).unwrap() else {
        panic!("complete Rust main discovery");
    };
    assert_eq!(contributions[0].main.as_deref(), Some(b"fixture::probe".as_slice()));
}

#[test]
fn unresolved_and_cyclic_origins_decline_the_whole_supplement() {
    let endian = Endian::Little;
    for target in [u32::MAX, 0] {
        let (mut info, abbrev, reference) = fixture(4, false, endian);
        let target = if target == 0 { (reference - 1) as u32 } else { target };
        info[reference..reference + 4].copy_from_slice(&target.to_le_bytes());
        assert!(decoded(&info, &abbrev, endian).is_none());
    }
}

#[test]
fn other_languages_imports_and_split_units_remain_uncovered() {
    let endian = Endian::Little;
    let (info, abbrev, _) = fixture(4, false, endian);
    let mut other = info.clone();
    other[12..14].copy_from_slice(&4u16.to_le_bytes());
    assert!(decoded(&other, &abbrev, endian).is_none());
    let mut imported = abbrev.clone();
    imported[15] = 0x08;
    assert!(decoded(&info, &imported, endian).is_none());
    let (mut split, abbrev, _) = fixture(5, false, endian);
    split[6] = 5;
    assert!(decoded(&split, &abbrev, endian).is_none());
}

#[test]
fn deep_function_lexical_blocks_do_not_enter_the_global_name_index() {
    let (mut info, mut abbrev, _) = fixture(4, false, Endian::Little);
    let function = abbrev.windows(3).position(|bytes| bytes == [4, 0x2e, 0]).unwrap();
    abbrev[function + 2] = 1;
    abbrev.pop();
    abbrev.extend([7, 0x0b, 1, 0, 0, 0]); // Lexical block, then abbrev terminator.
    let at = info.windows(8).position(|bytes| bytes == b"\x06STATIC\0").unwrap();
    let mut nested = vec![7; 256];
    nested.extend_from_slice(b"\x06local\0\0");
    nested.extend(std::iter::repeat_n(0, 257)); // Blocks and function.
    info.splice(at..at, nested);
    let length = (info.len() - 4) as u32;
    info[..4].copy_from_slice(&length.to_le_bytes());
    let names = decoded(&info, &abbrev, Endian::Little).unwrap();
    assert!(names.contains_key(b"fixture::probe".as_slice()));
    assert!(names.contains_key(b"fixture::STATIC".as_slice()));
    assert!(!names.keys().any(|name| name.windows(5).any(|part| part == b"local")));
}

#[test]
fn worker_counts_preserve_cu_order_scopes_origins_and_decline_order() {
    let mut info = Vec::new();
    let mut abbrev = Vec::new();
    for number in 0..16 {
        let (mut unit, declarations, _) = fixture(4, false, Endian::Little);
        let at = unit.windows(7).position(|bytes| bytes == b"fixture").unwrap();
        unit[at..at + 7].copy_from_slice(format!("mod_{number:03}").as_bytes());
        info.extend(unit);
        abbrev = declarations;
    }
    let missing = units(&info, false, Endian::Little).unwrap();
    let strings = Strings { strings: &[], offsets: &[], line_strings: &[], lines: &[] };
    let mut expected = None;
    for workers in [1, 2, 4] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
        let sections = DebugSections { info: &info, abbrev: &abbrev, ..DebugSections::default() };
        let Discovery::Complete(contributions) = pool.install(|| discover(&sections, &strings, &missing)).unwrap()
        else {
            panic!("supported multi-CU fixture declined")
        };
        let encoded: Vec<_> =
            contributions.into_iter().map(|unit| (unit.unit_offset, unit.names, unit.types)).collect();
        if let Some(expected) = &expected {
            assert_eq!(expected, &encoded)
        } else {
            expected = Some(encoded)
        }
        let names = pool.install(|| decoded(&info, &abbrev, Endian::Little)).unwrap();
        for number in 0..16 {
            assert!(names.contains_key(format!("mod_{number:03}::Widget").as_bytes()));
            assert!(names.contains_key(format!("mod_{number:03}::probe").as_bytes()));
        }
        let mut unsupported = info.clone();
        for index in [3, 7] {
            let offset = missing[index].offset as usize;
            unsupported[offset + 12..offset + 14].copy_from_slice(&4u16.to_le_bytes());
        }
        let sections = DebugSections { info: &unsupported, abbrev: &abbrev, ..DebugSections::default() };
        let Discovery::Unsupported(reason) = pool.install(|| discover(&sections, &strings, &missing)).unwrap() else {
            panic!("unsupported language accepted")
        };
        assert!(reason.starts_with(&format!("CU {:#x}:", missing[3].offset)), "{reason}");
    }
}

#[test]
fn global_names_follow_needed_local_origins_without_analyzing_unrelated_locals() {
    for needed in [false, true] {
        let (mut info, mut abbrev, reference) = fixture(4, false, Endian::Little);
        let function = abbrev.windows(3).position(|bytes| bytes == [4, 0x2e, 0]).unwrap();
        abbrev[function + 2] = 1;
        let at = info.windows(8).position(|bytes| bytes == b"\x06STATIC\0").unwrap();
        abbrev.pop();
        let mut child = vec![8];
        if needed {
            abbrev.extend([8, 0x2e, 0, 3, 8, 0x3f, 0x0c, 0x6e, 8, 0, 0, 0]);
            child.extend_from_slice(b"nested\0\x01_Rnested\0");
            info[reference..reference + 4].copy_from_slice(&(at as u32).to_le_bytes());
        } else {
            abbrev.extend([8, 0x2e, 0, 0x31, 0x13, 0, 0, 0]);
            child.extend_from_slice(&(at as u32).to_le_bytes()); // Unreachable self-origin.
        }
        child.push(0); // End function children.
        info.splice(at..at, child);
        let length = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&length.to_le_bytes());
        let names = decoded(&info, &abbrev, Endian::Little).unwrap();
        assert!(names.contains_key(b"fixture::probe".as_slice()));
        assert!(names.contains_key(b"fixture::STATIC".as_slice()));
        assert_eq!(names.contains_key(b"fixture::nested".as_slice()), needed);
        if needed {
            assert_eq!(names.get(b"fixture::nested".as_slice()), Some(&0x30));
        }
    }
}

#[test]
fn unnamed_namespaces_keep_gdb_scope_and_empty_names_fail_closed() {
    for attribute in [false, true] {
        let (mut info, mut abbrev, reference) = fixture(4, false, Endian::Little);
        let start = info.windows(8).position(|bytes| bytes == b"fixture\0").unwrap();
        let shift = if attribute { 7 } else { 8 };
        info.drain(start..start + shift);
        let reference = reference - shift;
        let target = u32::from_le_bytes(info[reference..reference + 4].try_into().unwrap());
        info[reference..reference + 4].copy_from_slice(&(target - shift as u32).to_le_bytes());
        let length = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&length.to_le_bytes());
        if !attribute {
            let at = abbrev.windows(7).position(|bytes| bytes == [2, 0x39, 1, 3, 8, 0, 0]).unwrap();
            abbrev.drain(at + 3..at + 5);
        }
        let names = decoded(&info, &abbrev, Endian::Little);
        if attribute {
            assert!(names.is_none());
        } else {
            let names = names.unwrap();
            assert_eq!(names.get(b"(anonymous namespace)".as_slice()), Some(&0x10));
            assert!(names.contains_key(b"(anonymous namespace)::Widget".as_slice()));
            assert!(names.contains_key(b"(anonymous namespace)::probe".as_slice()));
        }
    }
}

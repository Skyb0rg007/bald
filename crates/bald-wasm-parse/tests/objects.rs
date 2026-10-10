use std::mem::size_of;

use bald_input_storage::LinkStorage;
use bald_wasm_binary::binary::{Reader, name, section, sint, uint};
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_input_relocs::input_relocs::parse_relocations;
use bald_wasm_object::object::{Comdat, Import, Reloc, Symbol};
use bald_wasm_options::Options;
use bald_wasm_parse::parse;

const HEADER: &[u8] = b"\0asm\x01\0\0\0";

/// A `linking` custom section (version 2) holding `subsections`.
fn linking(subsections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    for &(id, body) in subsections {
        section(&mut linking, id, body);
    }
    linking
}

/// The `{:#}` rendering of the error parsing `bytes` must produce.
fn parse_error(file: &str, bytes: &[u8]) -> String {
    format!("{:#}", parse::parse(file.into(), bytes).err().unwrap())
}

/// Appends a `reloc.<target>` section of R_WASM_SECTION_OFFSET_I32 entries
/// against symbol 0 with zero addends.
fn offset_relocs(bytes: &mut Vec<u8>, target: &str, offsets: &[u32]) {
    let mut relocs = Vec::new();
    name(&mut relocs, &format!("reloc.{target}"));
    uint(&mut relocs, 0);
    uint(&mut relocs, offsets.len() as u32);
    for &offset in offsets {
        relocs.push(9);
        uint(&mut relocs, offset);
        relocs.extend_from_slice(&[0, 0]); // symbol and addend
    }
    section(bytes, 0, &relocs);
}

#[test]
fn counted_storage_rejects_huge_counts_and_duplicate_subsections() {
    let mut count = Vec::new();
    uint(&mut count, u32::MAX);
    count.extend_from_slice(&[0, 0, 0]);
    for id in [3, 10, 11] {
        let mut bytes = HEADER.to_vec();
        section(&mut bytes, id, &count);
        assert!(parse::parse("huge-count.o".into(), &bytes).is_err());
    }
    for id in [5, 6, 7, 8] {
        let mut bytes = HEADER.to_vec();
        section(&mut bytes, 0, &linking(&[(id, &[0]), (id, &[0])]));
        assert!(
            parse_error("duplicate.o", &bytes)
                .contains(&format!("duplicate linking subsection {id}"))
        );
    }
    let mut bytes = HEADER.to_vec();
    section(&mut bytes, 0, &linking(&[(8, &count)]));
    assert!(parse::parse("huge-symbol-count.o".into(), &bytes).is_err());
}

#[test]
fn compact_relocations_preserve_full_index_and_addend_widths() {
    let reloc = Reloc {
        kind: 14,
        offset: 17,
        index: u32::MAX,
        addend: i64::MIN,
    };
    assert_eq!(reloc.index(), u32::MAX as usize);
    assert_eq!(reloc.addend, i64::MIN);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(size_of::<Reloc>(), 24);
}

#[test]
fn symbol_names_borrow_input_and_retain_rewrites() {
    let storage = LinkStorage::new();
    let mut bytes = HEADER.to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    let mut imports = vec![1];
    name(&mut imports, "env");
    name(&mut imports, "host");
    imports.extend_from_slice(&[0, 0]);
    section(&mut bytes, 2, &imports);
    section(&mut bytes, 3, &[1, 0]);
    section(&mut bytes, 10, &[1, 2, 0, 0x0b]);
    let mut symbols = vec![3, 0, 0, 1];
    name(&mut symbols, "defined");
    symbols.extend_from_slice(&[0, 0x10, 0, 1, 0x10]);
    name(&mut symbols, "data_ref");
    section(&mut bytes, 0, &linking(&[(8, &symbols)]));
    let object = parse::parse("names.o".into(), &bytes).unwrap();
    assert_eq!(object.symbols[0].name, "defined");
    assert_eq!(object.symbols[1].name, "host");
    assert_eq!(object.symbols[2].name, "data_ref");
    let mut renamed = object.symbols[0].clone();
    renamed.name = storage.retain(format!("{}.alias", renamed.name));
    assert_eq!(object.symbols[0].name, "defined");
    assert_eq!(renamed.name, "defined.alias");
    drop(object);
    let offset = bytes
        .windows(7)
        .position(|name| name == b"defined")
        .unwrap();
    bytes[offset] = 0xff;
    assert!(parse::parse("invalid-name.o".into(), &bytes).is_err());
}

#[test]
fn imports_and_implicit_symbol_names_borrow_the_input() {
    let mut bytes = HEADER.to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    let mut imports = vec![2];
    for (label, kind, ty) in [("function", 0, &[0][..]), ("global", 3, &[0x7f, 0][..])] {
        name(&mut imports, "env");
        name(&mut imports, label);
        imports.push(kind);
        imports.extend_from_slice(ty);
    }
    section(&mut bytes, 2, &imports);
    section(
        &mut bytes,
        0,
        &linking(&[(8, &[2, 0, 0x10, 0, 2, 0x10, 0])]),
    );
    let object = parse::parse("imports.o".into(), &bytes).unwrap();
    let input = bytes.as_ptr_range();
    for (index, import) in object.imports.iter().chain(&object.globals).enumerate() {
        assert_eq!(object.symbols[index].name.as_ptr(), import.name.as_ptr());
        for value in [import.module, import.name] {
            assert!(input.contains(&value.as_ptr()));
        }
    }
    let storage = LinkStorage::new();
    let mut owned = Import {
        module: "env",
        name: storage.retain(String::from("generated")),
        ty: 0,
    };
    let copy = owned.clone();
    owned.name = storage.retain(format!("{}.changed", owned.name));
    assert_eq!(copy.name, "generated");
    assert_eq!(owned.name, "generated.changed");
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(size_of::<Symbol>(), 48);
        assert_eq!(size_of::<Import>(), 40);
    }
}

#[test]
fn debug_and_comdat_names_borrow_validated_input_bytes() {
    let mut bytes = HEADER.to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    section(&mut bytes, 3, &[1, 0]);
    section(&mut bytes, 10, &[1, 2, 0, 0x0b]);
    let mut comdat = vec![1];
    name(&mut comdat, "group-☃");
    comdat.extend_from_slice(&[0, 1, 1, 0]);
    let mut symbols = vec![1, 0, 0, 0];
    name(&mut symbols, "function");
    section(&mut bytes, 0, &linking(&[(7, &comdat), (8, &symbols)]));
    let mut debug = Vec::new();
    name(&mut debug, "name");
    let mut entries = vec![1, 0];
    name(&mut entries, "debug-☃");
    section(&mut debug, 1, &entries);
    section(&mut bytes, 0, &debug);
    let object = parse::parse("borrowed.o".into(), &bytes).unwrap();
    assert_eq!(object.comdats[0].name, "group-☃");
    assert_eq!(object.debug_names[&(1, 0)], "debug-☃");
    for value in [object.comdats[0].name, object.debug_names[&(1, 0)]] {
        let offset = bytes
            .windows(value.len())
            .position(|b| b == value.as_bytes())
            .unwrap();
        assert_eq!(value.as_ptr(), bytes[offset..].as_ptr());
    }
    #[cfg(target_pointer_width = "64")]
    assert_eq!(size_of::<Comdat>(), 40);
    drop(object);
    let valid_length = bytes.len();
    section(&mut bytes, 0, &debug);
    assert!(parse_error("duplicate.o", &bytes).contains("duplicate debug name index"));
    bytes.truncate(valid_length);
    for entries in [
        [(7, 3), (1, u32::MAX), (1, 1)],
        [(1, 1), (1, u32::MAX), (7, 3)],
    ] {
        let mut debug = Vec::new();
        name(&mut debug, "name");
        for (kind, index) in entries {
            let mut entry = vec![1];
            uint(&mut entry, index);
            name(&mut entry, "invalid");
            section(&mut debug, kind, &entry);
        }
        section(&mut bytes, 0, &debug);
        assert!(
            parse_error("invalid-names.o", &bytes).contains("invalid name index 1 in subsection 1")
        );
        bytes.truncate(valid_length);
    }
}

#[test]
fn large_debug_name_lists_preserve_duplicate_and_index_diagnostics() {
    for (reverse, duplicate) in [
        (false, None),
        (true, None),
        (false, Some(2500)),
        (false, Some(5000)),
    ] {
        let mut bytes = HEADER.to_vec();
        let mut debug = Vec::new();
        name(&mut debug, "name");
        let mut entries = Vec::new();
        uint(&mut entries, 5000 + u32::from(duplicate.is_some()));
        for offset in 0..5000 {
            let index = if reverse { 5000 - offset } else { offset + 1 };
            uint(&mut entries, index);
            name(&mut entries, "debug");
        }
        if let Some(index) = duplicate {
            uint(&mut entries, index);
            name(&mut entries, "duplicate");
        }
        section(&mut debug, 1, &entries);
        section(&mut bytes, 0, &debug);
        let expected = if duplicate.is_some() {
            "duplicate debug name index"
        } else {
            "invalid name index 1 in subsection 1"
        };
        assert!(parse_error("large-names.o", &bytes).contains(expected));
    }
}

/// A 16-byte `.debug_info` section, its section symbol, and one reloc
/// section per group.
fn debug_relocations(groups: &[&[u32]]) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    let mut debug = Vec::new();
    name(&mut debug, ".debug_info");
    debug.extend_from_slice(&[0; 16]);
    section(&mut bytes, 0, &debug);
    section(&mut bytes, 0, &linking(&[(8, &[1, 3, 0, 0])]));
    for offsets in groups {
        offset_relocs(&mut bytes, ".debug_info", offsets);
    }
    bytes
}

/// Four data segments of 16, 0, 16 and 16 bytes, their section symbol, and
/// one reloc section per group; also returns each segment's body offset.
fn data_relocations(groups: &[&[u32]]) -> (Vec<u8>, Vec<u32>) {
    let mut bytes = HEADER.to_vec();
    let mut data = vec![4];
    let mut starts = vec![];
    for size in [16, 0, 16, 16] {
        data.extend_from_slice(&[0, 0x41, 0, 0x0b, size]);
        starts.push(data.len() as u32);
        data.resize(data.len() + usize::from(size), 0);
    }
    section(&mut bytes, 11, &data);
    section(&mut bytes, 0, &linking(&[(8, &[1, 3, 0, 0])]));
    for offsets in groups {
        offset_relocs(&mut bytes, "DATA", offsets);
    }
    (bytes, starts)
}

#[test]
fn relocation_chunk_hint_handles_adjacent_reverse_and_empty_chunks() {
    let (_, starts) = data_relocations(&[]);
    let a = starts[0];
    let b = starts[2];
    let c = starts[3];
    let (bytes, _) = data_relocations(&[&[b + 8, c + 8, b, a + 12, a], &[a + 4, b + 4, c + 4]]);
    let object = parse::parse("data.o".into(), &bytes).unwrap();
    assert_eq!(
        object
            .data
            .iter()
            .map(|c| object
                .relocs(c)
                .iter()
                .map(|r| r.offset)
                .collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        [vec![12, 0, 4], vec![], vec![8, 0, 4], vec![8, 4]],
    );
    // Every body/header boundary: headers, straddling fields and overlaps fail.
    for first in [a, b, c] {
        for offset in 0..c + 20 {
            let (bytes, _) = data_relocations(&[&[first, offset]]);
            let inside = [a, b, c]
                .iter()
                .any(|&start| start <= offset && offset + 4 <= start + 16);
            let disjoint = offset + 4 <= first || first + 4 <= offset;
            assert_eq!(
                parse::parse("boundary.o".into(), &bytes).is_ok(),
                inside && disjoint,
                "first={first}, offset={offset}"
            );
        }
    }
}

#[test]
fn indexed_custom_routes_reject_truncation_without_panicking() {
    let bytes = debug_relocations(&[&[12, 4, 0, 8]]);
    for length in 0..bytes.len() {
        // Prefixes ending on a section boundary may parse; none may panic.
        let _ = parse::parse("truncated.o".into(), &bytes[..length]);
    }
    for offset in 0..32 {
        let bytes = debug_relocations(&[&[offset]]);
        assert_eq!(
            parse::parse("offset.o".into(), &bytes).is_ok(),
            offset <= 12
        );
    }
}

#[test]
fn initializer_alias_index_matches_first_symbol_oracle() {
    let storage = LinkStorage::new();
    let bytes = debug_relocations(&[]);
    let mut object = parse::parse("aliases.o".into(), &bytes).unwrap();
    for i in 0..128 {
        object.symbols.push(Symbol {
            kind: (i % 3) as u8,
            index: (i % 11) as u32,
            flags: 0,
            offset: 0,
            size: 0,
            alignment: 0,
            name: storage.retain(format!("alias{i}")),
        });
    }
    let reference = |kind, index| GlobalRef {
        start: 0,
        end: 1,
        kind,
        index,
    };
    for kind in 0..4 {
        for index in 0..13 {
            let expected = object
                .symbols
                .iter()
                .position(|s| s.kind == kind && s.index == index);
            assert_eq!(
                object.initializer_symbol(&reference(kind, index)).ok(),
                expected
            );
        }
    }
    object.initializer_symbols.take();
    object.symbols[1].index = 100;
    assert_eq!(object.initializer_symbol(&reference(0, 100)).unwrap(), 1);
}

#[test]
fn relocation_overlap_fast_path_matches_pairwise_oracle() {
    for a in 0u32..=12 {
        for b in 0u32..=12 {
            for c in 0u32..=12 {
                let bytes = debug_relocations(&[&[a, b], &[c]]);
                let disjoint = a.abs_diff(b) >= 4 && a.abs_diff(c) >= 4 && b.abs_diff(c) >= 4;
                assert_eq!(
                    parse::parse("ranges.o".into(), &bytes).is_ok(),
                    disjoint,
                    "offsets={a},{b},{c}"
                );
                let single = debug_relocations(&[&[a, b, c]]);
                assert_eq!(
                    parse::parse("single.o".into(), &single).is_ok(),
                    disjoint,
                    "single-section offsets={a},{b},{c}"
                );
            }
        }
    }
}

fn error_text<T>(result: anyhow::Result<T>) -> Option<String> {
    result.err().map(|error| format!("{error:#}"))
}

#[test]
fn stripped_debug_proofs_keep_full_decoder_errors_and_exceptional_records() {
    let opts = Options {
        strip_debug: true,
        ..Options::default()
    };
    let compare = |bytes: &[u8]| {
        let original = parse::parse("debug.o".into(), bytes);
        let filtered = parse::parse_for_link(&opts, "debug.o".into(), bytes);
        assert_eq!(error_text(filtered), error_text(original), "{bytes:?}");
    };
    let bytes = debug_relocations(&[&[0, 4, 8, 12]]);
    let ordinary = parse::parse("debug.o".into(), &bytes).unwrap();
    assert_eq!(ordinary.relocs(&ordinary.custom[0].chunk).iter().count(), 4);
    let stripped = parse::parse_for_link(&opts, "debug.o".into(), &bytes).unwrap();
    assert!(stripped.custom[0].chunk.relocs.is_empty());
    for position in 0..bytes.len() {
        compare(&bytes[..position]);
        for byte in 0..=255 {
            let mut changed = bytes.clone();
            changed[position] = byte;
            compare(&changed);
        }
    }
    for a in 0..=12 {
        for b in 0..=12 {
            for c in 0..=12 {
                compare(&debug_relocations(&[&[a, b, c]]));
                compare(&debug_relocations(&[&[a, b], &[c]]));
            }
        }
    }
    for groups in [&[&[8, 0, 4][..]][..], &[&[0, 4], &[8, 12]]] {
        let bytes = debug_relocations(groups);
        let stripped = parse::parse_for_link(&opts, "debug.o".into(), &bytes).unwrap();
        assert_eq!(
            stripped.relocs(&stripped.custom[0].chunk).iter().count(),
            groups.iter().map(|group| group.len()).sum::<usize>(),
        );
    }

    // Every proved kind against the full decoder, with both signed addend
    // extremes and non-canonical LEB forms.
    let empty = debug_relocations(&[]);
    for (kind, symbol_kind) in [(5, 1), (8, 0), (9, 3)] {
        for addend in [i32::MIN, -1, 0, i32::MAX] {
            let mut raw = vec![0, 1, kind, 4, 0];
            sint(&mut raw, addend);
            for mutation in 0..=raw.len() {
                let mut changed = raw.clone();
                if mutation < raw.len() {
                    changed[mutation] = 0xff;
                }
                let mut complete = parse::parse("probe.o".into(), &empty).unwrap();
                let mut filtered = parse::parse("probe.o".into(), &empty).unwrap();
                complete.symbols[0].kind = symbol_kind;
                filtered.symbols[0].kind = symbol_kind;
                let before = parse_relocations(&mut complete, &[0, 0], vec![&changed], false);
                let after = parse_relocations(&mut filtered, &[0, 0], vec![&changed], true);
                assert_eq!(error_text(after), error_text(before));
                if mutation == raw.len() {
                    assert!(filtered.custom[0].chunk.relocs.is_empty());
                    assert_eq!(complete.relocs(&complete.custom[0].chunk).iter().count(), 1);
                }
            }
        }
    }
}

#[test]
fn stripped_global_index_proofs_preserve_kinds_flags_and_mixed_lists() {
    let empty = debug_relocations(&[]);
    // Header target/count, then SECTION_OFFSET_I32, GLOBAL_INDEX_I32,
    // FUNCTION_OFFSET_I32, and MEMORY_ADDR_I32. Only the global index
    // lacks an addend. All fields occupy four bytes in the target.
    let mixed = [0, 4, 9, 0, 0, 0, 13, 4, 1, 8, 8, 2, 0, 5, 12, 3, 0];
    for global_kind in 0..=5 {
        for i in 0..=mixed.len() {
            for byte in 0..=256u16 {
                let mut bytes = mixed.to_vec();
                if byte == 256 {
                    bytes.truncate(i);
                } else if i < mixed.len() {
                    bytes[i] = byte as u8;
                }
                let mut full = parse::parse("mixed.o".into(), &empty).unwrap();
                full.symbols = [3, global_kind, 0, 1]
                    .map(|kind| {
                        let mut symbol = full.symbols[0].clone();
                        symbol.kind = kind;
                        symbol
                    })
                    .to_vec();
                let mut filtered = parse::parse("mixed.o".into(), &empty).unwrap();
                filtered.symbols = full.symbols.clone();
                let before = parse_relocations(&mut full, &[0, 0], vec![&bytes], false);
                let after = parse_relocations(&mut filtered, &[0, 0], vec![&bytes], true);
                let valid = before.is_ok();
                assert_eq!(error_text(after), error_text(before), "{bytes:?}");
                if valid {
                    assert_eq!(
                        filtered.custom[0].chunk.alignment_and_flags,
                        full.custom[0].chunk.alignment_and_flags
                    );
                }
                if i == mixed.len() {
                    assert_eq!(valid, global_kind <= 2);
                    if valid {
                        assert!(filtered.custom[0].chunk.relocs.is_empty());
                    }
                    break;
                }
            }
        }
    }
}

#[test]
fn validates_unordered_and_cross_section_relocations() {
    let bytes = debug_relocations(&[&[8, 0], &[4, 12]]);
    let object = parse::parse("debug.o".into(), &bytes).unwrap();
    assert_eq!(
        object
            .relocs(&object.custom[0].chunk)
            .iter()
            .map(|r| r.offset)
            .collect::<Vec<_>>(),
        [8, 0, 4, 12]
    );
    for groups in [&[&[0, 0][..]][..], &[&[4, 2]], &[&[0], &[3]]] {
        let bytes = debug_relocations(groups);
        assert!(parse_error("overlap.o", &bytes).contains("overlapping relocations"));
    }
    let bytes = debug_relocations(&[&[13]]);
    assert!(parse_error("outside.o", &bytes).contains("relocation outside function/data body"));
}

#[test]
fn fixed_width_values_round_trip_signed_unsigned_and_extremes() {
    let mut values = vec![0, 1, 63, 64, 127, 128, u32::MAX as u64, u64::MAX];
    for bit in 1..64 {
        values.extend([(1u64 << bit) - 1, 1u64 << bit]);
    }
    for kind in 0..=26 {
        let reloc = Reloc {
            kind,
            offset: 0,
            index: 0,
            addend: 0,
        };
        let width = reloc.width();
        for &value in &values {
            let mut field = vec![0; width];
            let result = reloc.write_value(&mut field, value);
            if width <= 5 && value > u32::MAX as u64 {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "32-bit relocation overflow"
                );
                continue;
            }
            result.unwrap();
            let mut reader = Reader::new(&field);
            let decoded = match width {
                4 => u32::from_le_bytes(field.as_slice().try_into().unwrap()) as u64,
                8 => u64::from_le_bytes(field.as_slice().try_into().unwrap()),
                5 if reloc.signed() => reader.i32().unwrap() as u32 as u64,
                5 => reader.u32().unwrap() as u64,
                10 if reloc.signed() => reader.i64().unwrap() as u64,
                10 => reader.u64().unwrap(),
                _ => unreachable!(),
            };
            assert_eq!(decoded, value, "kind={kind}, value={value}");
            if matches!(width, 5 | 10) {
                assert_eq!(reader.pos, width);
            }
        }
        assert_eq!(
            reloc
                .write_value(&mut vec![0; width - 1], 0)
                .unwrap_err()
                .to_string(),
            "invalid relocation field width"
        );
    }
}

#[test]
fn wide_parser_replays_ranges_and_preserves_later_errors() {
    for invalid in [false, true] {
        let mut bytes = HEADER.to_vec();
        let mut data = vec![2];
        let mut starts = Vec::new();
        for len in [16, 8] {
            data.extend([0, 0x41, 0, 0x0b, len]);
            starts.push(data.len() as u32);
            data.resize(data.len() + len as usize, 0);
        }
        section(&mut bytes, 11, &data);
        section(
            &mut bytes,
            0,
            &linking(&[(8, &[1, 1, 2, 1, b'd', 0, 0, 16])]),
        );
        let mut relocs = Vec::new();
        name(&mut relocs, "reloc.DATA");
        relocs.extend([0, 3]);
        for (index, (offset, addend)) in [
            (starts[0], 0),
            (starts[1], i64::MIN),
            (starts[0] + 8, i64::MAX),
        ]
        .into_iter()
        .enumerate()
        {
            relocs.push(16);
            uint(&mut relocs, offset);
            uint(&mut relocs, u32::from(invalid && index == 2));
            bald_binary_write::write_sleb128(&mut relocs, addend);
        }
        section(&mut bytes, 0, &relocs);
        if invalid {
            assert!(parse_error("wide.o", &bytes).contains("invalid relocation symbol index"));
            continue;
        }
        let object = parse::parse("wide.o".into(), &bytes).unwrap();
        assert!(!object.relocations.is_compact());
        let relocs = |chunk| {
            object
                .relocs(chunk)
                .iter()
                .map(|r| (r.offset, r.addend))
                .collect::<Vec<_>>()
        };
        assert_eq!(relocs(&object.data[0]), [(0, 0), (8, i64::MAX)]);
        assert_eq!(relocs(&object.data[1]), [(0, i64::MIN)]);
    }
}

fn memory_object(flags: u32, minimum: u64, maximum: Option<u64>, imported: bool) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    let mut body = vec![1];
    if imported {
        name(&mut body, "env");
        name(&mut body, "memory");
        body.push(2);
    }
    uint(&mut body, flags);
    bald_binary_write::write_uleb128(&mut body, minimum);
    if let Some(maximum) = maximum {
        bald_binary_write::write_uleb128(&mut body, maximum);
    }
    section(&mut bytes, if imported { 2 } else { 5 }, &body);
    section(&mut bytes, 0, &linking(&[]));
    bytes
}

#[test]
fn memory_minimum_cannot_exceed_its_maximum() {
    for imported in [false, true] {
        for flags in [1, 5] {
            let bytes = memory_object(flags, 2, Some(1), imported);
            assert!(parse::parse("reversed-memory.o".into(), &bytes).is_err());
        }
    }
}

#[test]
fn memory_limits_must_fit_the_declared_address_width() {
    for imported in [false, true] {
        for (flags, bound) in [(0, 1u64 << 16), (4, 1u64 << 48)] {
            for (minimum, maximum) in [(bound + 1, None), (0, Some(bound + 1))] {
                let bytes = memory_object(
                    flags | u32::from(maximum.is_some()),
                    minimum,
                    maximum,
                    imported,
                );
                assert!(parse::parse("oversized-memory.o".into(), &bytes).is_err());
            }
            let bytes = memory_object(flags | 1, bound, Some(bound), imported);
            assert!(parse::parse("maximum-memory.o".into(), &bytes).is_ok());
        }
    }
}

use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_object::object::Comdat;
use bald_wasm_object::object::Import;
use bald_wasm_object::object::Reloc;
use bald_wasm_object::object::Symbol;

#[cfg(test)]
mod tests {

    use bald_wasm_binary::binary::{blob, name, section, uint};
    use bald_wasm_input_relocs::input_relocs;
    use bald_wasm_parse::parse;

    #[test]
    fn counted_storage_rejects_huge_counts_and_duplicate_subsections() {
        let mut count = Vec::new();
        uint(&mut count, u32::MAX);
        count.extend_from_slice(&[0, 0, 0]);
        for id in [3, 10, 11] {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            section(&mut bytes, id, &count);
            assert!(parse::parse("huge-count.o".into(), &bytes).is_err());
        }
        for id in [5, 6, 7, 8] {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            let mut linking = Vec::new();
            name(&mut linking, "linking");
            uint(&mut linking, 2);
            section(&mut linking, id, &[0]);
            section(&mut linking, id, &[0]);
            section(&mut bytes, 0, &linking);
            let error = parse::parse("duplicate.o".into(), &bytes).err().unwrap();
            assert!(format!("{error:#}").contains(&format!("duplicate linking subsection {id}")));
        }
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        uint(&mut linking, 2);
        section(&mut linking, 8, &count);
        section(&mut bytes, 0, &linking);
        assert!(parse::parse("huge-symbol-count.o".into(), &bytes).is_err());
    }

    #[test]
    fn compact_relocations_preserve_full_index_and_addend_widths() {
        let reloc = super::Reloc {
            kind: 14,
            offset: 17,
            index: u32::MAX,
            addend: i64::MIN,
        };
        assert_eq!(reloc.index(), u32::MAX as usize);
        assert_eq!(reloc.clone().addend, i64::MIN);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<super::Reloc>(), 24);
    }

    #[test]
    fn symbol_names_borrow_input_and_retain_rewrites() {
        let storage = bald_input_storage::LinkStorage::new();
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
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
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        linking.extend_from_slice(&[2, 8]);
        blob(&mut linking, &symbols);
        section(&mut bytes, 0, &linking);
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
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 1, &[1, 0x60, 0, 0]);
        let mut imports = vec![2];
        for (label, kind, ty) in [("function", 0, &[0][..]), ("global", 3, &[0x7f, 0][..])] {
            name(&mut imports, "env");
            name(&mut imports, label);
            imports.push(kind);
            imports.extend_from_slice(ty);
        }
        section(&mut bytes, 2, &imports);
        let mut linking = vec![];
        name(&mut linking, "linking");
        linking.extend_from_slice(&[2, 8]);
        blob(&mut linking, &[2, 0, 0x10, 0, 2, 0x10, 0]);
        section(&mut bytes, 0, &linking);
        let object = parse::parse("imports.o".into(), &bytes).unwrap();
        for (index, import) in object.imports.iter().chain(&object.globals).enumerate() {
            assert_eq!(object.symbols[index].name.as_ptr(), import.name.as_ptr());
            for value in [import.module, import.name] {
                let pointer = value.as_ptr() as usize;
                assert!(
                    (bytes.as_ptr() as usize..bytes.as_ptr() as usize + bytes.len())
                        .contains(&pointer)
                );
            }
        }
        let storage = bald_input_storage::LinkStorage::new();
        let mut owned = super::Import {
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
            assert_eq!(std::mem::size_of::<super::Symbol>(), 48);
            assert_eq!(std::mem::size_of::<super::Import>(), 40);
        }
    }

    #[test]
    fn debug_and_comdat_names_borrow_validated_input_bytes() {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 1, &[1, 0x60, 0, 0]);
        section(&mut bytes, 3, &[1, 0]);
        section(&mut bytes, 10, &[1, 2, 0, 0x0b]);
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        linking.push(2);
        let mut comdat = vec![1];
        name(&mut comdat, "group-☃");
        comdat.extend_from_slice(&[0, 1, 1, 0]);
        section(&mut linking, 7, &comdat);
        let mut symbols = vec![1, 0, 0, 0];
        name(&mut symbols, "function");
        section(&mut linking, 8, &symbols);
        section(&mut bytes, 0, &linking);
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
        assert_eq!(std::mem::size_of::<super::Comdat>(), 40);
        drop(object);
        let valid_length = bytes.len();
        section(&mut bytes, 0, &debug);
        let error = parse::parse("duplicate.o".into(), &bytes).err().unwrap();
        assert!(format!("{error:#}").contains("duplicate debug name index"));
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
            let error = parse::parse("invalid-names.o".into(), &bytes)
                .err()
                .unwrap();
            assert!(format!("{error:#}").contains("invalid name index 1 in subsection 1"));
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
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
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
            let error = parse::parse("large-names.o".into(), &bytes).err().unwrap();
            let expected = if duplicate.is_some() {
                "duplicate debug name index"
            } else {
                "invalid name index 1 in subsection 1"
            };
            assert!(format!("{error:#}").contains(expected));
        }
    }

    fn debug_relocations(groups: &[&[u32]]) -> Vec<u8> {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut debug = Vec::new();
        name(&mut debug, ".debug_info");
        debug.extend_from_slice(&[0; 16]);
        section(&mut bytes, 0, &debug);
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        linking.extend_from_slice(&[2, 8]);
        // One section symbol naming the debug section above.
        blob(&mut linking, &[1, 3, 0, 0]);
        section(&mut bytes, 0, &linking);
        for offsets in groups {
            let mut relocs = Vec::new();
            name(&mut relocs, "reloc..debug_info");
            uint(&mut relocs, 0);
            uint(&mut relocs, offsets.len() as u32);
            for &offset in *offsets {
                relocs.push(9); // R_WASM_SECTION_OFFSET_I32
                uint(&mut relocs, offset);
                relocs.extend_from_slice(&[0, 0]); // symbol and addend
            }
            section(&mut bytes, 0, &relocs);
        }
        bytes
    }

    fn data_relocations(groups: &[&[u32]]) -> (Vec<u8>, Vec<u32>) {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut data = vec![4];
        let mut starts = vec![];
        for size in [16, 0, 16, 16] {
            data.extend_from_slice(&[0, 0x41, 0, 0x0b, size]);
            starts.push(data.len() as u32);
            data.resize(data.len() + usize::from(size), 0);
        }
        section(&mut bytes, 11, &data);
        let mut linking = vec![];
        name(&mut linking, "linking");
        linking.extend_from_slice(&[2, 8]);
        blob(&mut linking, &[1, 3, 0, 0]); // section symbol for DATA
        section(&mut bytes, 0, &linking);
        for offsets in groups {
            let mut relocs = vec![];
            name(&mut relocs, "reloc.DATA");
            uint(&mut relocs, 0);
            uint(&mut relocs, offsets.len() as u32);
            for &offset in *offsets {
                relocs.push(9);
                uint(&mut relocs, offset);
                relocs.extend_from_slice(&[0, 0]);
            }
            section(&mut bytes, 0, &relocs);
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
        // Exercise every body/header boundary after populating either hint.
        // The range check must reject headers, straddling fields, and overlaps.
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
            // Some prefixes end on a valid section boundary; they may parse.
            // Every other prefix must return an error, never panic.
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
        let storage = bald_input_storage::LinkStorage::new();
        let bytes = debug_relocations(&[]);
        let mut object = parse::parse("aliases.o".into(), &bytes).unwrap();
        for i in 0..128 {
            object.symbols.push(super::Symbol {
                kind: (i % 3) as u8,
                index: (i % 11) as u32,
                flags: 0,
                offset: 0,
                size: 0,
                alignment: 0,
                name: storage.retain(format!("alias{i}")),
            });
        }
        for kind in 0..4 {
            for index in 0..13 {
                let expected = object
                    .symbols
                    .iter()
                    .position(|s| s.kind == kind && s.index == index);
                let reference = super::GlobalRef {
                    start: 0,
                    end: 1,
                    kind,
                    index,
                };
                assert_eq!(object.initializer_symbol(&reference).ok(), expected);
            }
        }
        object.initializer_symbols.take();
        object.symbols[1].index = 100;
        let reference = super::GlobalRef {
            start: 0,
            end: 1,
            kind: 0,
            index: 100,
        };
        assert_eq!(object.initializer_symbol(&reference).unwrap(), 1);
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

    #[test]
    fn stripped_debug_proofs_keep_full_decoder_errors_and_exceptional_records() {
        let opts = bald_wasm_options::Options {
            strip_debug: true,
            ..bald_wasm_options::Options::default()
        };
        let compare = |bytes: &[u8]| {
            let original = parse::parse("debug.o".into(), bytes);
            let filtered = parse::parse_for_link(&opts, "debug.o".into(), bytes);
            assert_eq!(
                filtered.err().map(|error| format!("{error:#}")),
                original.err().map(|error| format!("{error:#}")),
                "{bytes:?}",
            );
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
        for groups in [vec![vec![8, 0, 4]], vec![vec![0, 4], vec![8, 12]]] {
            let parts: Vec<_> = groups.iter().map(Vec::as_slice).collect();
            let bytes = debug_relocations(&parts);
            let stripped = parse::parse_for_link(&opts, "debug.o".into(), &bytes).unwrap();
            assert_eq!(
                stripped.relocs(&stripped.custom[0].chunk).iter().count(),
                groups.iter().map(Vec::len).sum::<usize>(),
            );
        }

        // Exercise every proved kind against the full relocation decoder,
        // including both signed addend extremes and non-canonical LEB forms.
        for (kind, symbol_kind) in [(5, 1), (8, 0), (9, 3)] {
            for addend in [i32::MIN, -1, 0, i32::MAX] {
                let empty = debug_relocations(&[]);
                let mut raw = vec![0, 1, kind, 4, 0];
                bald_wasm_binary::binary::sint(&mut raw, addend);
                for mutation in 0..=raw.len() {
                    let mut changed = raw.clone();
                    if mutation < raw.len() {
                        changed[mutation] = 0xff;
                    }
                    let mut complete = parse::parse("probe.o".into(), &empty).unwrap();
                    let mut filtered = parse::parse("probe.o".into(), &empty).unwrap();
                    complete.symbols[0].kind = symbol_kind;
                    filtered.symbols[0].kind = symbol_kind;
                    let before = input_relocs::parse_relocations(
                        &mut complete,
                        &[0, 0],
                        vec![&changed],
                        false,
                    );
                    let after = input_relocs::parse_relocations(
                        &mut filtered,
                        &[0, 0],
                        vec![&changed],
                        true,
                    );
                    assert_eq!(
                        after.err().map(|error| format!("{error:#}")),
                        before.err().map(|error| format!("{error:#}")),
                    );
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
                    let before =
                        input_relocs::parse_relocations(&mut full, &[0, 0], vec![&bytes], false);
                    let after =
                        input_relocs::parse_relocations(&mut filtered, &[0, 0], vec![&bytes], true);
                    let valid = before.is_ok();
                    assert_eq!(
                        after.err().map(|e| format!("{e:#}")),
                        before.err().map(|e| format!("{e:#}")),
                        "{bytes:?}"
                    );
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
        for groups in [vec![vec![0, 0]], vec![vec![4, 2]], vec![vec![0], vec![3]]] {
            let slices: Vec<_> = groups.iter().map(Vec::as_slice).collect();
            let bytes = debug_relocations(&slices);
            let error = parse::parse("overlap.o".into(), &bytes).err().unwrap();
            assert!(format!("{error:#}").contains("overlapping relocations"));
        }
        let bytes = debug_relocations(&[&[13]]);
        let error = parse::parse("outside.o".into(), &bytes).err().unwrap();
        assert!(format!("{error:#}").contains("relocation outside function/data body"));
    }
}

#[cfg(test)]
mod fixed_relocation_encoding_tests {
    use super::*;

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
}

#[test]
fn wide_parser_replays_ranges_and_preserves_later_errors() {
    use bald_wasm_binary::binary::{blob, name, section, uint};
    for invalid in [false, true] {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut data = vec![2];
        let mut starts = Vec::new();
        for len in [16, 8] {
            data.extend([0, 0x41, 0, 0x0b, len]);
            starts.push(data.len() as u32);
            data.resize(data.len() + len as usize, 0);
        }
        section(&mut bytes, 11, &data);
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        linking.extend([2, 8]);
        blob(&mut linking, &[1, 1, 2, 1, b'd', 0, 0, 16]);
        section(&mut bytes, 0, &linking);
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
        let parsed = bald_wasm_parse::parse::parse("wide.o".into(), &bytes);
        if invalid {
            assert!(
                format!("{:#}", parsed.err().unwrap()).contains("invalid relocation symbol index")
            );
        } else {
            let object = parsed.unwrap();
            assert!(!object.relocations.is_compact());
            assert_eq!(
                object
                    .relocs(&object.data[0])
                    .iter()
                    .map(|r| (r.offset, r.addend))
                    .collect::<Vec<_>>(),
                [(0, 0), (8, i64::MAX)]
            );
            assert_eq!(
                object
                    .relocs(&object.data[1])
                    .iter()
                    .map(|r| (r.offset, r.addend))
                    .collect::<Vec<_>>(),
                [(0, i64::MIN)]
            );
        }
    }
}

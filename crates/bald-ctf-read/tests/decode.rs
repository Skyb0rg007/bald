use bald_ctf_read::{read, read_with_usage};
use bald_ctf_types::{Endian, Kind, Limits, ReadContext, Symbol, SymbolKind, TypeId};

const RAW: &[u8] = include_bytes!("fixtures/gcc-simple.ctf");
const ARCHIVE: &[u8] = include_bytes!("fixtures/gnu-conflicts.ctf");

fn word(bytes: &mut [u8], at: usize, value: u32, endian: Endian) {
    bytes[at..at + 4].copy_from_slice(&match endian {
        Endian::Little => value.to_le_bytes(),
        Endian::Big => value.to_be_bytes(),
    });
}

fn minimal(endian: Endian) -> Vec<u8> {
    let mut bytes = vec![0; 69];
    bytes[..4].copy_from_slice(&match endian {
        Endian::Little => [0xf2, 0xdf, 4, 2],
        Endian::Big => [0xdf, 0xf2, 4, 2],
    });
    word(&mut bytes, 44, 16, endian);
    word(&mut bytes, 48, 1, endian);
    word(&mut bytes, 56, 0x0600_0000, endian); // root integer
    word(&mut bytes, 60, 4, endian);
    word(&mut bytes, 64, 0x0100_0020, endian);
    bytes
}

#[test]
fn independently_generated_gnu_fixtures() {
    let raw = read(RAW, ReadContext::default(), Limits::default()).unwrap();
    bald_ctf_validate::validate(&raw, Limits::default()).unwrap();
    assert_eq!(raw.entries[0].dictionary.types.len(), 2);
    assert_eq!(raw.entries[0].dictionary.objects[0].name, b"a");
    let Kind::Struct { members, .. } = &raw.entries[0].dictionary.types[0].kind else { panic!("expected struct") };
    assert_eq!(members[0].name, b"x");
    assert_eq!(members[0].ty, TypeId(2));
    let archive = read(ARCHIVE, ReadContext::default(), Limits::default()).unwrap();
    bald_ctf_validate::validate(&archive, Limits::default()).unwrap();
    assert_eq!(archive.model, 2);
    assert_eq!(archive.entries.len(), 3);
    assert_eq!(archive.entries[0].name, b".ctf");
    assert!(archive.entries[1..].iter().all(|e| e.dictionary.parent.as_deref() == Some(b".ctf")));
}

#[test]
fn both_endian_and_compressed_payloads() {
    for endian in [Endian::Little, Endian::Big] {
        let bytes = minimal(endian);
        let plain = read(&bytes, ReadContext::default(), Limits::default()).unwrap();
        assert_eq!(plain.entries[0].dictionary.endian, endian);
        assert_eq!(plain.entries[0].dictionary.types[0].kind, Kind::Integer { size: 4, encoding: 0x0100_0020 });
        let mut compressed = bytes[..52].to_vec();
        compressed[3] |= 1;
        compressed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&bytes[52..], 6));
        assert_eq!(read(&compressed, ReadContext::default(), Limits::default()).unwrap(), plain);
        let mut trailing = compressed.clone();
        trailing.push(0);
        let error = read(&trailing, ReadContext::default(), Limits::default()).unwrap_err();
        assert!(error.to_string().contains("trailing bytes"));
        word(&mut compressed, 48, 100, endian);
        assert!(read(&compressed, ReadContext::default(), Limits::default()).is_err());
    }
}

#[test]
fn external_dynamic_strings_and_unindexed_symbols() {
    let mut bytes = RAW.to_vec();
    // GCC's object name index occupies payload offset 4.
    word(&mut bytes, 56, 0x8000_0001, Endian::Little);
    assert!(read(&bytes, ReadContext::default(), Limits::default()).is_err());
    let strings = b"\0external\0";
    let ctx = ReadContext { strings: Some(strings), ..ReadContext::default() };
    assert_eq!(read(&bytes, ctx, Limits::default()).unwrap().entries[0].dictionary.objects[0].name, b"external");
    bytes[3] |= 8;
    assert!(read(&bytes, ctx, Limits::default()).is_err());
    let ctx = ReadContext { dynamic_strings: Some(strings), ..ReadContext::default() };
    assert_eq!(read(&bytes, ctx, Limits::default()).unwrap().entries[0].dictionary.objects[0].name, b"external");
    // Remove the object index and shift all following section offsets by four.
    let mut bytes = RAW.to_vec();
    bytes.drain(56..60);
    for field in [32, 36, 40, 44] {
        let value = u32::from_le_bytes(bytes[field..field + 4].try_into().unwrap());
        word(&mut bytes, field, value - 4, Endian::Little);
    }
    let symbols = [
        Symbol { name: b"ignored", kind: SymbolKind::Object, defined: false, value: 1 },
        Symbol { name: b"matched", kind: SymbolKind::Object, defined: true, value: 8 },
    ];
    let ctx = ReadContext { symbols: &symbols, ..ReadContext::default() };
    assert_eq!(read(&bytes, ctx, Limits::default()).unwrap().entries[0].dictionary.objects[0].name, b"matched");
    assert!(read(&bytes, ReadContext::default(), Limits::default()).is_err());
}

#[test]
fn malformed_inputs_and_budgets() {
    for bytes in [RAW, ARCHIVE] {
        for end in 0..bytes.len() {
            assert!(
                read(&bytes[..end], ReadContext::default(), Limits::default()).is_err(),
                "accepted prefix length {end}"
            );
        }
    }
    for (field, value) in [(16, u32::MAX), (44, u32::MAX), (48, u32::MAX), (56, u32::MAX)] {
        let mut bytes = RAW.to_vec();
        word(&mut bytes, field, value, Endian::Little);
        assert!(read(&bytes, ReadContext::default(), Limits::default()).is_err());
    }
    let limits = Limits { max_types: 1, ..Limits::default() };
    assert!(read(RAW, ReadContext::default(), limits).is_err());
    let limits = Limits { max_strings: 1, ..Limits::default() };
    assert!(read(ARCHIVE, ReadContext::default(), limits).is_err());
    let mut bytes = ARCHIVE.to_vec();
    bytes[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(read(&bytes, ReadContext::default(), Limits::default()).is_err());
    // Mutation corpus exercises checked lengths, kind dispatch and string refs.
    for at in 0..RAW.len() {
        let mut bytes = RAW.to_vec();
        bytes[at] ^= 0xff;
        let _ = read(&bytes, ReadContext::default(), Limits::default());
    }
}

#[test]
fn legacy_headers_ids_and_inline_function_records() {
    for endian in [Endian::Little, Endian::Big] {
        for version in [1, 3] {
            let mut data = Vec::new();
            let put32 = |data: &mut Vec<u8>, value: u32| {
                data.extend_from_slice(&match endian {
                    Endian::Little => value.to_le_bytes(),
                    Endian::Big => value.to_be_bytes(),
                })
            };
            let put16 = |data: &mut Vec<u8>, value: u16| {
                data.extend_from_slice(&match endian {
                    Endian::Little => value.to_le_bytes(),
                    Endian::Big => value.to_be_bytes(),
                })
            };
            // Three arguments ending in zero: two named arguments plus varargs.
            if version == 1 {
                put16(&mut data, (5 << 11) | 3);
                for id in [0x8001, 0x8001, 0x8001, 0, 0] {
                    put16(&mut data, id);
                }
            } else {
                put32(&mut data, (5 << 26) | 3);
                for id in [0x8000_0001, 0x8000_0001, 0x8000_0001, 0] {
                    put32(&mut data, id);
                }
            }
            let types = data.len() as u32;
            put32(&mut data, 8); // int name
            if version == 1 {
                put16(&mut data, (1 << 11) | (1 << 10));
                put16(&mut data, 4);
            } else {
                put32(&mut data, 0x0600_0000);
                put32(&mut data, 4);
            }
            put32(&mut data, 0x0100_0020);
            let strings = data.len() as u32;
            data.extend_from_slice(b"\0parent\0int\0");
            let mut bytes = vec![0; 40];
            bytes[..4].copy_from_slice(&match endian {
                Endian::Little => [0xf2, 0xdf, version, 0],
                Endian::Big => [0xdf, 0xf2, version, 0],
            });
            word(&mut bytes, 8, 1, endian); // parent dictionary
            word(&mut bytes, 24, types, endian);
            let at = 28;
            word(&mut bytes, at, types, endian);
            word(&mut bytes, at + 4, strings, endian);
            word(&mut bytes, at + 8, 12, endian);
            bytes.extend(data);
            let symbols = [Symbol { name: b"f", kind: SymbolKind::Function, defined: true, value: 8 }];
            let context = ReadContext { symbols: &symbols, ..ReadContext::default() };
            let decoded = read(&bytes, context, Limits::default()).unwrap();
            let dictionary = &decoded.entries[0].dictionary;
            assert_eq!(dictionary.parent.as_deref(), Some(b"parent".as_slice()));
            assert_eq!(dictionary.functions[0].ty, TypeId(0x8000_0002));
            assert_eq!(
                dictionary.types[1].kind,
                Kind::Function { returns: TypeId(0x8000_0001), args: vec![TypeId(0x8000_0001); 2], variadic: true }
            );
            assert!(read(&bytes, ReadContext::default(), Limits::default()).is_err());
        }
    }
}

#[test]
fn exact_usage_and_cumulative_compressed_input_budget() {
    for fixture in [RAW, ARCHIVE] {
        let (container, usage) = read_with_usage(fixture, ReadContext::default(), Limits::default()).unwrap();
        assert_eq!(usage.expanded_bytes, fixture.len());
        assert_eq!(usage.dictionaries, container.entries.len());
        assert_eq!(usage.types, container.entries.iter().map(|e| e.dictionary.types.len()).sum::<usize>());
    }
    // Most inflated bytes are unused strings, invisible in the semantic graph.
    let mut plain = minimal(Endian::Little);
    plain.resize(52 + 16 + 8192, 0);
    word(&mut plain, 48, 8192, Endian::Little);
    let mut compressed = plain[..52].to_vec();
    compressed[3] |= 1;
    compressed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&plain[52..], 6));
    assert!(compressed.len() < plain.len() / 10);
    let limits = Limits { max_bytes: plain.len() * 2 - 1, ..Limits::default() };
    let (_, usage) = read_with_usage(&compressed, ReadContext::default(), limits).unwrap();
    assert_eq!(usage.expanded_bytes, plain.len());
    assert_eq!(usage.copied_strings, 4); // synthetic .ctf entry name only
    assert_eq!(usage.types, 1);
    assert_eq!(usage.references, 0);
    assert_eq!(usage.dictionaries, 1);
    let remaining = Limits {
        max_bytes: limits.max_bytes - usage.expanded_bytes,
        max_strings: limits.max_strings - usage.copied_strings,
        max_types: limits.max_types - usage.types,
        max_references: limits.max_references - usage.references,
        max_dictionaries: limits.max_dictionaries - usage.dictionaries,
    };
    assert!(read_with_usage(&compressed, ReadContext::default(), remaining).is_err());
    // Archive alignment padding belongs outside each compressed dictionary.
    let mut archive = vec![0; 56];
    archive[..8].copy_from_slice(&0x8b47_f2a4_d762_3eeb_u64.to_le_bytes());
    archive[8..16].copy_from_slice(&2_u64.to_le_bytes());
    archive[16..24].copy_from_slice(&1_u64.to_le_bytes());
    archive[32..40].copy_from_slice(&56_u64.to_le_bytes());
    archive.extend_from_slice(&(compressed.len() as u64 + 8).to_le_bytes());
    archive.extend_from_slice(&compressed);
    archive.resize(archive.len().next_multiple_of(8), 0);
    let names = archive.len() as u64;
    archive[24..32].copy_from_slice(&names.to_le_bytes());
    archive.extend_from_slice(b".ctf\0");
    let (_, archive_usage) = read_with_usage(&archive, ReadContext::default(), Limits::default()).unwrap();
    assert_eq!(archive_usage.expanded_bytes, archive.len() - compressed.len() + plain.len());
}

#[test]
fn corrupt_compression_has_a_bounded_diagnostic() {
    let mut plain = minimal(Endian::Little);
    plain.resize(52 + 16 + 65536, 0);
    word(&mut plain, 48, 65536, Endian::Little);
    let mut compressed = plain[..52].to_vec();
    compressed[3] |= 1;
    compressed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&plain[52..], 6));
    *compressed.last_mut().unwrap() ^= 1; // corruption detected after inflation
    let error = read(&compressed, ReadContext::default(), Limits::default()).unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("Adler32Mismatch"));
    assert!(diagnostic.len() < 200, "decompression error included payload bytes");
}

#[test]
fn oversized_archive_member_name_has_a_bounded_diagnostic() {
    let mut archive = ARCHIVE.to_vec();
    let names = u64::from_le_bytes(archive[24..32].try_into().unwrap()) as usize;
    let dictionaries = u64::from_le_bytes(archive[32..40].try_into().unwrap()) as usize;
    let name_offset = (archive.len() - names) as u64;
    archive[40..48].copy_from_slice(&name_offset.to_le_bytes());
    archive.resize(archive.len() + 65536, b'a');
    archive.push(0);
    archive[dictionaries + 8] ^= 0xff; // trigger dictionary diagnostic context
    let error = read(&archive, ReadContext::default(), Limits::default()).unwrap_err();
    assert!(format!("{error:#}").len() < 500);
}

#[test]
fn malformed_v1_label_ids_do_not_truncate_high_bits() {
    let mut bytes = vec![0; 40 + 8 + 12 + 1];
    bytes[..4].copy_from_slice(&[0xf2, 0xdf, 1, 0]);
    for at in [16, 20, 24, 28] {
        word(&mut bytes, at, 8, Endian::Little);
    }
    word(&mut bytes, 32, 20, Endian::Little);
    word(&mut bytes, 36, 1, Endian::Little);
    word(&mut bytes, 44, 0x0001_8001, Endian::Little);
    bytes[52..54].copy_from_slice(&((1_u16 << 11) | (1 << 10)).to_le_bytes());
    bytes[54..56].copy_from_slice(&4_u16.to_le_bytes());
    word(&mut bytes, 56, 0x0100_0020, Endian::Little);
    let error = read(&bytes, ReadContext::default(), Limits::default()).unwrap_err();
    assert!(error.to_string().contains("16 bits"));
}

#[test]
fn independent_gnu_wire1_header_variables_labels_and_exact_usage() {
    let little = include_bytes!("fixtures/gnu-wire1-label-variable.ctf");
    let big = include_bytes!("fixtures/wire1-be-label-variable.ctf");
    let mut dictionaries = Vec::new();
    for (fixture, endian) in [(little.as_slice(), Endian::Little), (big.as_slice(), Endian::Big)] {
        let (decoded, usage) = read_with_usage(fixture, ReadContext::default(), Limits::default()).unwrap();
        bald_ctf_validate::validate(&decoded, Limits::default()).unwrap();
        assert_eq!(usage.expanded_bytes, fixture.len());
        assert_eq!(usage.types, 5);
        assert_eq!(usage.dictionaries, 1);
        let dictionary = &decoded.entries[0].dictionary;
        assert_eq!(dictionary.endian, endian);
        assert_eq!(dictionary.labels[0].name, b"full");
        assert_eq!(dictionary.labels[0].last_type, TypeId(5));
        assert_eq!(dictionary.variables[0].name, b"legacy_variable");
        assert_eq!(dictionary.variables[0].ty, TypeId(3));
        assert!(matches!(dictionary.types[1].kind, Kind::Pointer(TypeId(3))));
        assert!(matches!(dictionary.types[4].kind, Kind::Array { element: TypeId(2), index: TypeId(1), count: 3 }));
        for end in 0..fixture.len() {
            assert!(read(&fixture[..end], ReadContext::default(), Limits::default()).is_err());
        }
        let exact = Limits { max_bytes: fixture.len(), ..Limits::default() };
        assert!(read(fixture, ReadContext::default(), exact).is_ok());
        assert!(read(fixture, ReadContext::default(), Limits { max_bytes: fixture.len() - 1, ..exact }).is_err());
        let mut compressed = fixture[..40].to_vec();
        compressed[3] |= 1;
        compressed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&fixture[40..], 6));
        let (again, compressed_usage) = read_with_usage(&compressed, ReadContext::default(), exact).unwrap();
        assert_eq!(again, decoded);
        assert_eq!(compressed_usage.expanded_bytes, fixture.len());
        let total = fixture.len() * 2 - 1;
        let remaining = Limits { max_bytes: total - compressed_usage.expanded_bytes, ..Limits::default() };
        assert!(read_with_usage(&compressed, ReadContext::default(), remaining).is_err());
        dictionaries.push(dictionary.clone());
    }
    assert_eq!(dictionaries[0].types, dictionaries[1].types);
    assert_eq!(dictionaries[0].labels, dictionaries[1].labels);
    assert_eq!(dictionaries[0].variables, dictionaries[1].variables);
}

fn v1_with_symbol_table(endian: Endian, ids: &[u16], functions: bool) -> Vec<u8> {
    let mut bytes = vec![0; 40];
    bytes[..4].copy_from_slice(&match endian {
        Endian::Little => [0xf2, 0xdf, 1, 0],
        Endian::Big => [0xdf, 0xf2, 1, 0],
    });
    let count = u32::try_from(ids.len() * 2).unwrap();
    for at in [20, 24, 28] {
        word(&mut bytes, at, count, endian);
    }
    if functions {
        word(&mut bytes, 20, 0, endian);
    }
    word(&mut bytes, 32, count + 12, endian);
    word(&mut bytes, 36, 1, endian);
    for id in ids {
        bytes.extend_from_slice(&match endian {
            Endian::Little => id.to_le_bytes(),
            Endian::Big => id.to_be_bytes(),
        });
    }
    bytes.extend_from_slice(&[0; 12]);
    let at = 40 + count as usize;
    bytes[at + 4..at + 6].copy_from_slice(&match endian {
        Endian::Little => 0x0c00_u16.to_le_bytes(),
        Endian::Big => 0x0c00_u16.to_be_bytes(),
    });
    bytes[at + 6..at + 8].copy_from_slice(&match endian {
        Endian::Little => 4_u16.to_le_bytes(),
        Endian::Big => 4_u16.to_be_bytes(),
    });
    word(&mut bytes, at + 8, 0x0100_0020, endian);
    bytes.push(0);
    bytes
}

#[test]
fn v1_final_zero_alignment_does_not_require_an_extra_symbol() {
    let objects = [Symbol { name: b"object", kind: SymbolKind::Object, defined: true, value: 1 }];
    let functions = [
        Symbol { name: b"function", kind: SymbolKind::Function, defined: true, value: 1 },
        Symbol { name: b"untyped", kind: SymbolKind::Function, defined: true, value: 2 },
    ];
    for endian in [Endian::Little, Endian::Big] {
        let context = ReadContext { symbols: &objects, ..ReadContext::default() };
        let bytes = v1_with_symbol_table(endian, &[1, 0], false);
        let parsed = read(&bytes, context, Limits::default()).unwrap();
        assert_eq!(parsed.entries[0].dictionary.objects.len(), 1);
        assert_eq!(parsed.entries[0].dictionary.objects[0].name, b"object");
        for ids in [&[1, 1][..], &[1, 0, 0, 0][..]] {
            assert!(read(&v1_with_symbol_table(endian, ids, false), context, Limits::default()).is_err());
        }
        let context = ReadContext { symbols: &functions, ..ReadContext::default() };
        let bytes = v1_with_symbol_table(endian, &[5 << 11, 1, 0, 0], true);
        let parsed = read(&bytes, context, Limits::default()).unwrap();
        assert_eq!(parsed.entries[0].dictionary.functions.len(), 1);
        assert_eq!(parsed.entries[0].dictionary.functions[0].name, b"function");
        assert_eq!(parsed.entries[0].dictionary.types.len(), 2); // synthetic function appended
        let missing = ReadContext { symbols: &functions[..1], ..ReadContext::default() };
        assert!(read(&bytes, missing, Limits::default()).is_err()); // an interior zero still has a symbol
    }
}

#[test]
fn v1_original_ids_cannot_overlap_the_parent_child_bit() {
    let mut bytes = vec![0; 40 + 32768 * 8 + 1];
    bytes[..4].copy_from_slice(&[0xf2, 0xdf, 1, 0]);
    word(&mut bytes, 32, 32768 * 8, Endian::Little);
    word(&mut bytes, 36, 1, Endian::Little);
    let error = read(&bytes, ReadContext::default(), Limits::default()).unwrap_err();
    assert!(error.to_string().contains("15 bits"));
}

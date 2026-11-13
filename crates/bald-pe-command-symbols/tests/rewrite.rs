use bald_coff::CoffObject;
use bald_pe_command_symbols::{Renames, absolute_object, redirect, rewrite, wrap_renames};

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

fn weak_reference(big: bool, search: usize) -> (Vec<u8>, usize, usize) {
    let (header, size) = if big { (56, 20) } else { (20, 18) };
    let mut bytes = vec![0; header + size * 3 + 4];
    if big {
        bytes[..56].copy_from_slice(&bigobj()[..56]);
        put32(&mut bytes, 44, 0);
        put32(&mut bytes, 48, header);
        put32(&mut bytes, 52, 3);
    } else {
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        put32(&mut bytes, 8, header);
        put32(&mut bytes, 12, 3);
    }
    bytes[header] = b't';
    bytes[header + size - 2] = 105;
    bytes[header + size - 1] = 1;
    put32(&mut bytes, header + size, 2);
    put32(&mut bytes, header + size + 4, search);
    bytes[header + size * 2..header + size * 2 + 8].copy_from_slice(b"fallback");
    bytes[header + size * 2 + 12..header + size * 3 - 4].fill(255);
    bytes[header + size * 3 - 2] = 2;
    put32(&mut bytes, header + size * 3, 4);
    (bytes, header, size)
}

#[test]
fn wrap_renames_weak_external_names_without_changing_fallback_records() {
    for big in [false, true] {
        for search in [1, 3] {
            let (bytes, header, size) = weak_reference(big, search);
            let rewritten = Renames::new(&["t".into()], false, false, &[]).rewrite(&bytes).unwrap();
            let object = CoffObject::parse("weak.obj", &rewritten).unwrap();
            assert_eq!(object.symbol_name(&object.symbols[0]), b"__wrap_t");
            assert_eq!(object.symbols[0].storage_class, 105);
            assert_eq!(&rewritten[header + size..header + size * 3], &bytes[header + size..header + size * 3]);
            assert!(rewrite(&bytes, &wrap_renames(&["t".into()], false)).is_none());
            assert!(Renames::new(&["t".into()], false, true, &[]).rewrite(&bytes).is_none());
        }
    }
}

#[test]
fn wrapped_weak_symbols_preserve_trailing_payload_and_absolute_fallback() {
    for big in [false, true] {
        let (mut bytes, header, _) = weak_reference(big, 1);
        bytes.extend_from_slice(b"sentinel payload");
        let rewritten = Renames::new(&["t".into()], false, false, &[]).rewrite(&bytes).unwrap();
        assert_eq!(&rewritten[header..bytes.len()], &bytes[header..]);
        let object = CoffObject::parse("trailing-weak.obj", &rewritten).unwrap();
        let fallback = object.weak_fallback_index(bald_coff_types::SymbolId::from_u32(0)).unwrap();
        assert_eq!(fallback.index(), 2);
        assert_eq!(object.symbols[fallback.index()].section_number, -1);
    }
}

#[test]
fn gnu_defsym_redirects_undefined_names_and_preserves_defined_records_and_lld_policy() {
    let aliases = [("t".into(), "target_function".into())];
    let gnu = Renames::new(&[], false, false, &aliases);
    let lld = Renames::new(&[], false, true, &aliases);
    for big in [false, true] {
        let (bytes, _, _) = weak_reference(big, 1);
        let rewritten = gnu.rewrite(&bytes).unwrap();
        let object = CoffObject::parse("alias.obj", &rewritten).unwrap();
        assert_eq!(object.symbol_name(&object.symbols[0]), b"target_function");
        assert_eq!(object.symbols[0].storage_class, 2);
        assert!(lld.rewrite(&bytes).is_none());
    }
    let mut strong = absolute_object(0x8664, &[("t".into(), 0)]).unwrap();
    assert!(gnu.rewrite(&strong).is_none());
    strong[32..34].fill(0);
    let rewritten = gnu.rewrite(&strong).unwrap();
    let object = CoffObject::parse("strong-alias.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"target_function");
    assert!(lld.rewrite(&strong).is_none());
}

#[test]
fn command_aliases_compose_after_wrapping_and_keep_immediate_expression_roots() {
    let aliases = [("t".into(), "t2".into()), ("t2".into(), "t3".into())];
    let rewrites = Renames::new(&["t".into()], false, false, &aliases);
    let mut bytes = absolute_object(0x8664, &[("__real_t".into(), 0)]).unwrap();
    bytes[32..34].fill(0);
    let rewritten = rewrites.rewrite(&bytes).unwrap();
    let object = CoffObject::parse("wrapped-alias.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"t3");
    let mut directives = Vec::new();
    bald_pe_command_symbols::append_alias_directives(&mut directives, &aliases, true);
    assert_eq!(directives, ["/alternatename:t=t2", "/include:t2", "/alternatename:t2=t3", "/include:t3"]);
}

// A BigObj with a normal section, a defined f, and an undefined f. Both
// rewriting paths must use the 56-byte header's actual table coordinates.
fn bigobj() -> Vec<u8> {
    let mut bytes = vec![0; 56 + 40 + 4 + 10 + 40 + 4];
    bytes[..8].copy_from_slice(&[0, 0, 255, 255, 2, 0, 100, 170]);
    bytes[12..28].copy_from_slice(&[
        0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
    ]);
    put32(&mut bytes, 44, 1);
    put32(&mut bytes, 48, 110);
    put32(&mut bytes, 52, 2);
    bytes[56..61].copy_from_slice(b".text");
    for (at, value) in [(72, 4), (76, 96), (80, 100), (92, 0x60000020)] {
        put32(&mut bytes, at, value);
    }
    bytes[88..90].copy_from_slice(&1u16.to_le_bytes());
    bytes[108..110].copy_from_slice(&3u16.to_le_bytes());
    for at in [110, 130] {
        bytes[at] = b'f';
        bytes[at + 18] = 2;
    }
    put32(&mut bytes, 122, 1);
    put32(&mut bytes, 150, 4);
    bytes
}

#[test]
fn bigobj_wrap_uses_the_wide_header_and_preserves_definitions() {
    let rewritten = rewrite(&bigobj(), &wrap_renames(&["f".into()], false)).unwrap();
    let object = CoffObject::parse("wrap.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"f");
    assert_eq!(object.symbol_name(&object.symbols[1]), b"__wrap_f");
}

#[test]
fn bigobj_lto_redirect_appends_a_symbol_and_retargets_the_call() {
    let rewritten =
        redirect::redirect_definitions(&bigobj(), &redirect::wrapped_definitions(&["f".into()], false)).unwrap();
    let object = CoffObject::parse("redirect.obj", &rewritten).unwrap();
    assert_eq!(object.header.number_of_sections, 1);
    assert_eq!(object.header.number_of_symbols, 3);
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(object.symbol_name(&object.symbols[relocation.symbol.index()]), b"__wrap_f");
}

#[test]
fn wrap_keeps_raw_data_after_the_string_table_at_its_original_offset() {
    let mut bytes = absolute_object(0x8664, &[("malloc".into(), 0)]).unwrap();
    bytes[32..34].fill(0); // undefined
    // Insert the section header before the existing tables.
    bytes.splice(20..20, [0; 40]);
    put32(&mut bytes, 8, 60);
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    let raw = bytes.len();
    bytes.extend_from_slice(b"retained");
    bytes[20..25].copy_from_slice(b".data");
    put32(&mut bytes, 36, 8);
    put32(&mut bytes, 40, raw);
    put32(&mut bytes, 56, 0xc0000040);
    let rewritten = rewrite(&bytes, &wrap_renames(&["malloc".into()], false)).unwrap();
    let object = CoffObject::parse("trailing.obj", &rewritten).unwrap();
    assert_eq!(object.symbol_name(&object.symbols[0]), b"__wrap_malloc");
    assert_eq!(object.section_data(&object.sections[0]), b"retained");
}

#[test]
fn malformed_auxiliary_counts_are_not_repaired_into_valid_objects() {
    for at in [129, 149] {
        let mut bytes = bigobj();
        bytes[at] = 255;
        assert!(rewrite(&bytes, &wrap_renames(&["f".into()], false)).is_none());
        assert!(
            redirect::redirect_definitions(&bytes, &redirect::wrapped_definitions(&["f".into()], false),).is_none()
        );
    }
}

#[test]
fn redirect_preserves_trailing_payload_and_weak_auxiliary_identity() {
    let mut bytes = bigobj();
    // A weak external f with a fallback index of one, followed by its auxiliary.
    bytes.splice(130..130, [0; 20]);
    bytes[128] = 105;
    bytes[129] = 1;
    put32(&mut bytes, 130, 2);
    put32(&mut bytes, 134, 3);
    put32(&mut bytes, 52, 3);
    bytes.extend_from_slice(b"trailing sentinel");
    let rewritten =
        redirect::redirect_definitions(&bytes, &redirect::wrapped_definitions(&["f".into()], false)).unwrap();
    assert_eq!(&rewritten[130..150], &bytes[130..150]);
    assert_eq!(&rewritten[174..191], b"trailing sentinel");
    let object = CoffObject::parse("weak.obj", &rewritten).unwrap();
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(object.symbol_name(&object.symbols[relocation.symbol.index()]), b"__wrap_f");
}

#[test]
fn redirect_accepts_empty_string_tables_but_refuses_truncated_ones() {
    let wrapped = redirect::wrapped_definitions(&["f".into()], false);
    let mut bytes = bigobj();
    put32(&mut bytes, 150, 0);
    let rewritten = redirect::redirect_definitions(&bytes, &wrapped).unwrap();
    assert!(CoffObject::parse("empty.obj", &rewritten).is_ok());
    for size in [1, 2, 3, 5, 100] {
        put32(&mut bytes, 150, size);
        assert!(redirect::redirect_definitions(&bytes, &wrapped).is_none());
    }
}

#[test]
fn redirect_retargets_relocations_stored_after_the_original_tables() {
    let mut bytes = bigobj();
    let relocation = bytes[100..110].to_vec();
    let offset = bytes.len();
    bytes.extend_from_slice(&relocation);
    put32(&mut bytes, 80, offset);
    let rewritten =
        redirect::redirect_definitions(&bytes, &redirect::wrapped_definitions(&["f".into()], false)).unwrap();
    let object = CoffObject::parse("trailing-relocations.obj", &rewritten).unwrap();
    let relocation = object.relocs(0).next().unwrap();
    assert_eq!(object.symbol_name(&object.symbols[relocation.symbol.index()]), b"__wrap_f");
}

mod reference;

// Build independently of the benchmark: start from absolute_object's symbol
// and string tables, widen records for BigObj, then add section/relocation data.
fn ranked_fixture(count: usize, width: usize, big: bool, trailing: bool, skipped: usize) -> (Vec<u8>, Vec<String>) {
    let names: Vec<_> = (0..count)
        .map(|i| format!("{}{:08x}", "n".repeat(width - 8), i))
        .chain(std::iter::once("unwrapped".into()))
        .collect();
    let absolute = absolute_object(0x8664, &names.iter().map(|s| (s.clone(), 0)).collect::<Vec<_>>()).unwrap();
    let header = if big { 56 } else { 20 };
    let size = if big { 20 } else { 18 };
    let relocations = count * 3 + 1;
    let table = header + 40 + if trailing { 0 } else { 4 + relocations * 10 };
    let mut out = vec![0; table];
    for i in 0..names.len() {
        let record = &absolute[20 + i * 18..20 + (i + 1) * 18];
        let mut encoded = vec![0; size];
        encoded[..12].copy_from_slice(&record[..12]);
        encoded[12] = 1;
        encoded[size - 4..].copy_from_slice(&record[14..18]);
        out.extend_from_slice(&encoded);
    }
    out.extend_from_slice(&absolute[20 + names.len() * 18..]);
    let raw = if trailing { out.len() } else { header + 40 };
    let relocs = raw + 4;
    out.resize(out.len().max(relocs + relocations * 10), 0);
    out[raw..raw + 4].copy_from_slice(b"data");
    for i in 0..relocations {
        put32(&mut out, relocs + i * 10 + 4, i * 37 % names.len());
        out[relocs + i * 10 + 8..relocs + i * 10 + 10].copy_from_slice(&4u16.to_le_bytes());
    }
    if big {
        out[..56].copy_from_slice(&bigobj()[..56]);
        out[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
        put32(&mut out, 48, table);
        put32(&mut out, 52, names.len());
    } else {
        out[..20].copy_from_slice(&absolute[..20]);
        out[2..4].copy_from_slice(&1u16.to_le_bytes());
        put32(&mut out, 8, table);
    }
    let name: &[u8] = if skipped == 1 {
        b".pdata"
    } else if skipped == 2 {
        b".debug$S"
    } else {
        b".text"
    };
    out[header..header + name.len()].copy_from_slice(name);
    put32(&mut out, header + 16, 4);
    put32(&mut out, header + 20, raw);
    put32(&mut out, header + 24, relocs);
    out[header + 32..header + 34].copy_from_slice(&(relocations as u16).to_le_bytes());
    put32(&mut out, header + 36, 0x60000020 | if skipped == 2 { 0x02000000 } else { 0 });
    (out, names)
}

#[test]
fn wrapper_ranks_match_the_frozen_writer_for_many_names_and_aliases() {
    use rustc_hash::FxHashMap;
    for count in [0, 1, 2, 7, 8, 9, 16, 63, 64, 65, 191, 192, 193, 257] {
        for width in [8, 9, 16, 257] {
            for big in [false, true] {
                for trailing in [false, true] {
                    for skipped in 0..3 {
                        let (bytes, names) = ranked_fixture(count, width, big, trailing, skipped);
                        for aliases in [false, true] {
                            let wrapped: FxHashMap<Vec<u8>, Vec<u8>> = names[..count]
                                .iter()
                                .enumerate()
                                .map(|(i, name)| {
                                    let target = if aliases { i / 3 } else { i };
                                    let mut value = vec![0xff; width];
                                    value.extend_from_slice(names[target].as_bytes());
                                    (name.as_bytes().to_vec(), value)
                                })
                                .collect();
                            let actual = redirect::redirect_definitions(&bytes, &wrapped);
                            assert_eq!(
                                actual,
                                reference::redirect_definitions(&bytes, &wrapped),
                                "count={count} width={width} big={big} trailing={trailing} skipped={skipped} aliases={aliases}"
                            );
                            assert_eq!(actual.is_some(), count != 0);
                            let object = CoffObject::parse("ranked.obj", actual.as_deref().unwrap_or(&bytes)).unwrap();
                            for (i, relocation) in object.relocs(0).enumerate() {
                                let original = names[i * 37 % names.len()].as_bytes();
                                let expected = if skipped == 0 {
                                    wrapped.get(original).map_or(original, Vec::as_slice)
                                } else {
                                    original
                                };
                                assert_eq!(object.symbol_name(&object.symbols[relocation.symbol.index()]), expected);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn replacement_record_widths_preserve_inline_names_and_bigobj_padding() {
    use rustc_hash::FxHashMap;
    for count in [1, 3, 65] {
        for width in [0, 1, 7, 8, 9, 255] {
            for big in [false, true] {
                for trailing in [false, true] {
                    let (bytes, names) = ranked_fixture(count, 8, big, trailing, 0);
                    let wrapped: FxHashMap<Vec<u8>, Vec<u8>> = names[..count]
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            let mut replacement = vec![b'x'; width];
                            if let Some(last) = replacement.last_mut() {
                                *last = 1 + (i % 251) as u8;
                            }
                            (name.as_bytes().to_vec(), replacement)
                        })
                        .collect();
                    let actual = redirect::redirect_definitions(&bytes, &wrapped);
                    assert_eq!(actual, reference::redirect_definitions(&bytes, &wrapped));
                    // Empty replacement names keep the original emitted bytes;
                    // the public transformer does not validate their spelling.
                    if width == 0 {
                        continue;
                    }
                    let object = CoffObject::parse("record-width.obj", actual.as_deref().unwrap()).unwrap();
                    for (i, relocation) in object.relocs(0).enumerate() {
                        let original = names[i * 37 % names.len()].as_bytes();
                        let expected = wrapped.get(original).map_or(original, Vec::as_slice);
                        assert_eq!(object.symbol_name(&object.symbols[relocation.symbol.index()]), expected);
                    }
                }
            }
        }
    }
}

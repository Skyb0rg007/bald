use bald_binary_read::endian::Endian;
use bald_elf_section_table::parse;
use bald_output_debug_split::{add_section, section, split};
use bald_test_support_elf_rewrite::fixture;

fn bytes<'a>(image: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    section(image, name).unwrap().map(|(bytes, _)| bytes)
}

/// The fixture's 512 section symbols alternate between `.text` (even) and
/// `.debug_info` (odd); removing the debug section removes its symbols.
#[test]
fn split_and_added_sections_partition_debug_data_for_every_class_order_and_relocation_kind() {
    for is64 in [false, true] {
        let symbol = if is64 { 24 } else { 16 };
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                for count in [0, 1, 31, 513, 1024, 65536] {
                    for debug_size in [0, 1, 4096] {
                        let input = fixture(is64, endian, rela, count, debug_size);
                        let debug_info = bytes(&input, b".debug_info").unwrap();
                        assert_eq!(debug_info.len(), debug_size);
                        let (debug, program) = split(&input, b"program.dbg").unwrap();
                        assert_eq!(bytes(&program, b".debug_info"), None);
                        assert_eq!(bytes(&program, b".text"), Some(&[0x90; 16][..]));
                        assert!(bytes(&program, b".gnu_debuglink").unwrap().starts_with(b"program.dbg\0"));
                        assert_eq!(bytes(&program, b".symtab").unwrap().len(), 257 * symbol);
                        assert_eq!(bytes(&debug, b".debug_info"), Some(debug_info));
                        assert_eq!(bytes(&debug, b".text"), None);
                        assert_eq!(bytes(&debug, b".symtab").unwrap().len(), 513 * symbol);

                        let added = add_section(&input, &[b".debug_info"], b".audit", b"audit").unwrap();
                        assert_eq!(bytes(&added, b".audit"), Some(&b"audit"[..]));
                        assert_eq!(bytes(&added, b".debug_info"), None);
                        assert_eq!(bytes(&added, b".symtab").unwrap().len(), 257 * symbol);
                        let relocations = if rela { ".rela.text" } else { ".rel.text" };
                        let entry = if rela { 3 } else { 2 } * if is64 { 8 } else { 4 };
                        assert_eq!(bytes(&added, relocations.as_bytes()).unwrap().len(), count * entry);
                    }
                }
            }
        }
    }
}

#[test]
fn relocation_types_offsets_and_addends_survive_symbol_renumbering() {
    for is64 in [false, true] {
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                let mut input = fixture(is64, endian, rela, 1024, 127);
                let image = parse(&input).unwrap();
                let format = image.format;
                let word = format.word_size();
                let header = &image.shdrs[5];
                let start = header.sh_offset as usize;
                let entry = header.sh_entsize as usize;
                let shift = if is64 { 32 } else { 8 };
                let mask = if is64 { 0xffff_ffff } else { 0xff };
                for i in 0..1024 {
                    // Out-of-range symbol references become symbol zero, and all relocation-type bits must survive.
                    let symbol = if i % 7 == 0 { 10000 } else { i % 513 };
                    let info = ((symbol as u64) << shift) | (mask - i as u64 % 256);
                    let at = start + i * entry;
                    input[at..at + word].copy_from_slice(&format.word_bytes(i as u64 * 4).unwrap());
                    input[at + word..at + word * 2].copy_from_slice(&format.word_bytes(info).unwrap());
                    if rela {
                        input[at + word * 2..at + word * 3].copy_from_slice(
                            &format.word_bytes((if is64 { u64::MAX } else { u64::from(u32::MAX) }) - i as u64).unwrap(),
                        );
                    }
                }
                let output = add_section(&input, &[b".debug_info"], b".audit", b"audit").unwrap();
                let rewritten = parse(&output).unwrap();
                let reloc = rewritten.shdrs.iter().find(|sh| sh.name == header.name).unwrap();
                for i in 0..1024 {
                    let old_at = start + i * entry;
                    let at = reloc.sh_offset as usize + i * entry;
                    let old_info = format.word(&input, old_at + word).unwrap();
                    let old_symbol = old_info >> shift;
                    let new_symbol = if old_symbol < 513 && old_symbol.is_multiple_of(2) { old_symbol / 2 } else { 0 };
                    assert_eq!(format.word(&output, at + word).unwrap(), (new_symbol << shift) | (old_info & mask));
                    assert_eq!(&output[at..at + word], &input[old_at..old_at + word]);
                    if rela {
                        assert_eq!(&output[at + word * 2..at + entry], &input[old_at + word * 2..old_at + entry]);
                    }
                }
            }
        }
    }
}

#[test]
fn truncated_and_modified_images_fail_without_panicking() {
    for is64 in [false, true] {
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                let input = fixture(is64, endian, rela, 31, 63);
                // The section headers end the image, so every prefix loses some.
                for end in 0..input.len() {
                    assert!(split(&input[..end], b"program.dbg").is_err(), "{end}");
                    assert!(add_section(&input[..end], &[b".debug_info"], b".audit", b"audit").is_err(), "{end}");
                }
                let image = parse(&input).unwrap();
                let format = image.format;
                let word = format.word_size();
                let shoff = format.word(&input, format.shoff_at()).unwrap() as usize;
                for index in [3, 5] {
                    // size, flags, offset, link and entry size: exercise partial
                    // records, pinned symbols, skipped tables and invalid ranges.
                    let base = shoff + index * format.shdr_size();
                    let fields = if is64 { [32, 8, 24, 40, 56] } else { [20, 8, 16, 24, 36] };
                    for (field, value) in
                        fields.into_iter().zip([image.shdrs[index].sh_size - 1, 2, u32::MAX as u64, 0, 0])
                    {
                        let mut changed = input.clone();
                        let width = if field == (if is64 { 40 } else { 24 }) { 4 } else { word };
                        let bytes = if width == 4 {
                            endian.bytes32(value as u32).to_vec()
                        } else {
                            endian.bytes64(value).to_vec()
                        };
                        changed[base + field..base + field + width].copy_from_slice(&bytes);
                        let _ = split(&changed, b"program.dbg");
                        let _ = add_section(&changed, &[b".debug_info"], b".audit", b"audit");
                    }
                }
            }
        }
    }
}

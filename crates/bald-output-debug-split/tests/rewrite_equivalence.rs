use anyhow::Result;
use bald_binary_read::endian::Endian;
use bald_elf_section_table::parse;
use bald_output_debug_split::{add_section, split};
use bald_test_support_elf_rewrite::fixture;

// Frozen implementation from fb88c7ffe, including the scalar CRC and allocating
// relocation-field writer. Keep its modules conventional and independent.
#[allow(dead_code)]
mod reference;

fn outcome<T>(result: Result<T>) -> Result<T, String> {
    result.map_err(|error| format!("{error:#}"))
}

fn compare(input: &[u8]) {
    assert_eq!(
        outcome(split(input, b"program.dbg")),
        outcome(reference::split(input, b"program.dbg"))
    );
    assert_eq!(
        outcome(add_section(input, &[b".debug_info"], b".audit", b"audit")),
        outcome(reference::add_section(
            input,
            &[b".debug_info"],
            b".audit",
            b"audit"
        ))
    );
}

#[test]
fn complete_outputs_match_original_for_every_class_order_and_relocation_kind() {
    for is64 in [false, true] {
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                for count in [0, 1, 31, 513, 1024, 65536] {
                    for debug_size in [0, 1, 4096] {
                        compare(&fixture(is64, endian, rela, count, debug_size));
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
                    // Out-of-range symbol references follow the original zero
                    // fallback, and all relocation-type bits must survive.
                    let symbol = if i % 7 == 0 { 10000 } else { i % 513 };
                    let info = ((symbol as u64) << shift) | (mask - i as u64 % 256);
                    let at = start + i * entry;
                    input[at..at + word].copy_from_slice(&format.word_bytes(i as u64 * 4).unwrap());
                    input[at + word..at + word * 2]
                        .copy_from_slice(&format.word_bytes(info).unwrap());
                    if rela {
                        input[at + word * 2..at + word * 3].copy_from_slice(
                            &format
                                .word_bytes(
                                    (if is64 { u64::MAX } else { u64::from(u32::MAX) }) - i as u64,
                                )
                                .unwrap(),
                        );
                    }
                }
                compare(&input);
                let output = add_section(&input, &[b".debug_info"], b".audit", b"audit").unwrap();
                let rewritten = parse(&output).unwrap();
                let reloc = rewritten
                    .shdrs
                    .iter()
                    .find(|sh| sh.name == header.name)
                    .unwrap();
                for i in 0..1024 {
                    let old_at = start + i * entry;
                    let at = reloc.sh_offset as usize + i * entry;
                    let old_info = format.word(&input, old_at + word).unwrap();
                    let old_symbol = old_info >> shift;
                    let new_symbol = if old_symbol < 513 && old_symbol.is_multiple_of(2) {
                        old_symbol / 2
                    } else {
                        0
                    };
                    assert_eq!(
                        format.word(&output, at + word).unwrap(),
                        (new_symbol << shift) | (old_info & mask)
                    );
                    assert_eq!(&output[at..at + word], &input[old_at..old_at + word]);
                    if rela {
                        assert_eq!(
                            &output[at + word * 2..at + entry],
                            &input[old_at + word * 2..old_at + entry]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn truncated_and_modified_images_retain_outputs_and_errors() {
    for is64 in [false, true] {
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                let input = fixture(is64, endian, rela, 31, 63);
                for end in 0..input.len() {
                    compare(&input[..end]);
                }
                let image = parse(&input).unwrap();
                let format = image.format;
                let word = format.word_size();
                let shoff = format.word(&input, format.shoff_at()).unwrap() as usize;
                for index in [3, 5] {
                    // size, flags, offset, link and entry size: exercise partial
                    // records, pinned symbols, skipped tables and invalid ranges.
                    let base = shoff + index * format.shdr_size();
                    let fields = if is64 {
                        [32, 8, 24, 40, 56]
                    } else {
                        [20, 8, 16, 24, 36]
                    };
                    for (field, value) in fields.into_iter().zip([
                        image.shdrs[index].sh_size - 1,
                        2,
                        u32::MAX as u64,
                        0,
                        0,
                    ]) {
                        let mut changed = input.clone();
                        let width = if field == (if is64 { 40 } else { 24 }) {
                            4
                        } else {
                            word
                        };
                        let bytes = if width == 4 {
                            endian.bytes32(value as u32).to_vec()
                        } else {
                            endian.bytes64(value).to_vec()
                        };
                        changed[base + field..base + field + width].copy_from_slice(&bytes);
                        compare(&changed);
                    }
                }
            }
        }
    }
}

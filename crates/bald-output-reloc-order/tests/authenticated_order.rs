use bald_elf_abi::Sym;
use bald_elf_types::Arch;

#[test]
fn authenticated_resolvers_follow_ordinary_relocations_in_both_byte_orders() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be, Arch::X86_64] {
        for lld in [false, true] {
            for combine in [false, true] {
                let relative = bald_elf_arch_dynamic::r_relative(arch);
                let irelative = bald_elf_arch_dynamic::r_irelative(arch);
                let kinds = [1044, relative, irelative, 257];
                let mut bytes = Vec::new();
                for (index, kind) in kinds.into_iter().enumerate() {
                    for word in [index as u64 * 8, u64::from(kind), 0] {
                        bytes.extend(if arch.big_endian() {
                            word.to_be_bytes()
                        } else {
                            word.to_le_bytes()
                        });
                    }
                }
                bald_output_reloc_order::sort(&mut bytes, arch, &[] as &[Sym], lld, combine);
                let ordered: Vec<u32> = bytes
                    .as_chunks::<24>()
                    .0
                    .iter()
                    .map(|record| {
                        let word = record[8..16].try_into().unwrap();
                        if arch.big_endian() {
                            u64::from_be_bytes(word) as u32
                        } else {
                            u64::from_le_bytes(word) as u32
                        }
                    })
                    .collect();
                // Stable category sorting and LLD symbol/offset ordering agree here.
                assert_eq!(ordered[0], relative);
                if arch.is_aarch64() {
                    assert_eq!(ordered[1], 257);
                    assert_eq!(ordered[2..], [1044, irelative]);
                } else {
                    assert_eq!(ordered[1..], [1044, 257, irelative]);
                }
            }
        }
    }
}

#[test]
fn record_widths_byte_orders_and_symbol_categories_match_the_ordering_contract() {
    let symbols: Vec<Sym> = [(0, 0), (10, 1), (10, 0), (1, 1)]
        .into_iter()
        .map(|(st_info, st_shndx)| Sym {
            st_name: 0,
            st_info,
            st_other: 0,
            st_shndx,
            st_value: 0,
            st_size: 0,
        })
        .collect();
    for arch in [
        Arch::Arm,
        Arch::ArmBe,
        Arch::Riscv32,
        Arch::Riscv32Be,
        Arch::Aarch64,
        Arch::Aarch64Be,
        Arch::X86_64,
    ] {
        for lld in [false, true] {
            for combine in [false, true] {
                let relative = bald_elf_arch_dynamic::r_relative(arch);
                let irelative = bald_elf_arch_dynamic::r_irelative(arch);
                let width = arch.word_size() as usize;
                let size = arch.reloc_entry_size() as usize;
                let mut rows = Vec::new();
                let mut bytes = Vec::new();
                for index in 0..96u64 {
                    let symbol = (index * 17 + 3) % 4;
                    let kind = match index % 4 {
                        0 => relative,
                        1 => irelative,
                        2 if arch.is_aarch64() => 1044,
                        _ => 1,
                    };
                    let offset = (index * 43 % 97) * 8;
                    let category = if kind == irelative || arch.is_aarch64() && kind == 1044 {
                        3
                    } else if !lld && symbol == 1 {
                        2
                    } else if kind == relative {
                        0
                    } else {
                        1
                    };
                    let key = if lld && combine {
                        (category, symbol, offset)
                    } else {
                        (category, 0, 0)
                    };
                    let info = if width == 4 {
                        symbol << 8 | u64::from(kind)
                    } else {
                        symbol << 32 | u64::from(kind)
                    };
                    let mut record = Vec::new();
                    for word in [offset, info, index] {
                        if record.len() == size {
                            break;
                        }
                        let encoded = if arch.big_endian() {
                            word.to_be_bytes()
                        } else {
                            word.to_le_bytes()
                        };
                        record.extend_from_slice(if arch.big_endian() {
                            &encoded[8 - width..]
                        } else {
                            &encoded[..width]
                        });
                    }
                    bytes.extend_from_slice(&record);
                    rows.push((key, record));
                }
                rows.sort_by_key(|row| row.0);
                let expected: Vec<u8> = rows.into_iter().flat_map(|row| row.1).collect();
                bald_output_reloc_order::sort(&mut bytes, arch, &symbols, lld, combine);
                assert_eq!(bytes, expected, "{arch:?}, lld={lld}, combine={combine}");
            }
        }
    }
}

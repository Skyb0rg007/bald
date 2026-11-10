use bald_elf_abi::Sym;
use bald_elf_types::{Arch, SHN_XINDEX, STT_TLS};
use bald_output_tail::{SectionHeaderPlan, ShndxTable, SymbolTablePlan, TailLayout, TailMode, TailRequest, write_tail};

fn render(arch: Arch, entries: &[(Sym, &[u8])], extended: bool, reused: bool, tail: &mut [u8]) -> anyhow::Result<()> {
    let stride = if arch.is_32bit() { 16 } else { 24 };
    let symbol_bytes = (entries.len() + 1) * stride;
    let string_bytes = 1 + entries.iter().map(|(_, name)| name.len() + 1).sum::<usize>();
    let strings_end = (symbol_bytes + string_bytes) as u64;
    let indices = extended.then(|| ShndxTable {
        name: 0,
        offset: strings_end.next_multiple_of(4),
        size: (entries.len() as u64 + 1) * 4,
    });
    let end = indices.map_or(strings_end, |table| table.end());
    let first = entries.len() / 3;
    let second = first * 2;
    let locals = [&entries[..first], &entries[first..second]];
    let totals = |entries: &[(Sym, &[u8])]| entries.iter().map(|(_, name)| name.len() + 1).sum();
    let local_meta = [totals(locals[0]), totals(locals[1])];
    let globals = &entries[second..];
    let global_meta: Vec<_> = globals.chunks(2).map(totals).collect();
    write_tail(
        TailRequest {
            layout: TailLayout {
                arch,
                dynamic_tables: None,
                dynamic_first_global: 1,
                plt_relocations: None,
                outsecs: &[],
                order: &[],
                emit_relocs: &[],
                link_order_targets: &[],
                verneed_count: 0,
                verdef_count: 0,
            },
            symbols: SymbolTablePlan {
                local_chunks: &locals,
                global_syms: globals,
                local_meta: &local_meta,
                global_meta: &global_meta,
                gchunk: 2,
                strip: false,
                symtab_off: 0,
                symtab_size: symbol_bytes as u64,
                strtab_off: symbol_bytes as u64,
                strtab_size: string_bytes as u64,
                first_global: second as u32 + 1,
            },
            sections: SectionHeaderPlan {
                shstrtab_off: end,
                shoff: end,
                no_shdrs: true,
                shstrtab: &[],
                name_offsets: &[],
                symtab_name: None,
                strtab_name: None,
                symtab_shndx: indices,
                shstrtab_name: 0,
            },
            mode: TailMode {
                compare_reused: reused,
                hash_id: false,
                tail_chunk: 0,
                streaming_write: false,
                giant_write: false,
                prepared_covers_output: false,
            },
        },
        tail,
    )?;
    Ok(())
}

// Independent ELF field encoding, including the SHN_XINDEX side table.
fn expected(arch: Arch, entries: &[(Sym, &[u8])], extended: bool) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, value: u64, width: usize, big: bool) {
        if big {
            out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
        } else {
            out.extend_from_slice(&value.to_le_bytes()[..width]);
        }
    }
    let narrow = arch.is_32bit();
    let big = arch.big_endian();
    let mut out = vec![0; if narrow { 16 } else { 24 }];
    let mut names = vec![0];
    for &(symbol, name) in entries {
        put(&mut out, names.len() as u64, 4, big);
        if narrow {
            put(&mut out, symbol.st_value as u32 as u64, 4, big);
            put(&mut out, symbol.st_size, 4, big);
        }
        out.extend_from_slice(&[symbol.st_info, symbol.st_other]);
        put(&mut out, symbol.st_shndx as u64, 2, big);
        if !narrow {
            put(&mut out, symbol.st_value, 8, big);
            put(&mut out, symbol.st_size, 8, big);
        }
        names.extend_from_slice(name);
        names.push(0);
    }
    out.extend_from_slice(&names);
    if extended {
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(&[0; 4]);
        for &(symbol, _) in entries {
            put(&mut out, if symbol.st_shndx == SHN_XINDEX { symbol.st_name as u64 } else { 0 }, 4, big);
        }
    }
    out.extend_from_slice(&[0xa5; 23]);
    out
}

#[test]
fn symbol_units_preserve_exact_bytes_across_formats_offsets_and_reuse() {
    let names: Vec<Vec<u8>> = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 129]
        .into_iter()
        .map(|n| (0..n).map(|i| (i % 251) as u8).collect())
        .collect();
    for arch in [Arch::X86_64, Arch::S390x, Arch::X86, Arch::ArmBe] {
        for extended in [false, true] {
            let entries: Vec<_> = names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    (
                        Sym {
                            st_name: 0x1234_5678,
                            st_info: if index == 1 { STT_TLS } else { 2 },
                            st_other: 3,
                            st_shndx: if extended && index % 2 == 0 { SHN_XINDEX } else { 5 },
                            st_value: if index == 1 {
                                (-32768i64) as u64
                            } else if arch.is_32bit() {
                                u32::MAX as u64
                            } else {
                                u64::MAX
                            },
                            st_size: if arch.is_32bit() { u32::MAX as u64 } else { u64::MAX },
                        },
                        name.as_slice(),
                    )
                })
                .collect();
            let wanted = expected(arch, &entries, extended);
            // A one-byte prefix also proves the packed ELF64 destination is unaligned-safe.
            let mut backing = vec![0xa5; wanted.len() + 1];
            render(arch, &entries, extended, false, &mut backing[1..]).unwrap();
            assert_eq!(backing[0], 0xa5);
            assert_eq!(&backing[1..], wanted, "{arch:?} extended={extended}");
            render(arch, &entries, extended, true, &mut backing[1..]).unwrap();
            assert_eq!(&backing[1..], wanted, "reused {arch:?} extended={extended}");
            let stride = if arch.is_32bit() { 16 } else { 24 };
            backing[1 + stride + stride - 1] ^= 0x80; // First real symbol, after the null entry.
            render(arch, &entries, extended, true, &mut backing[1..]).unwrap();
            assert_eq!(&backing[1..], wanted, "changed symbol reuse {arch:?} extended={extended}");
            let first_name = 1 + (entries.len() + 1) * stride + 2;
            backing[first_name] ^= 0x40; // First nonempty name, after the leading/empty NULs.
            render(arch, &entries, extended, true, &mut backing[1..]).unwrap();
            assert_eq!(&backing[1..], wanted, "changed name reuse {arch:?} extended={extended}");
        }
    }
}

#[test]
fn elf32_fallback_retains_value_and_size_overflow_checks() {
    for arch in [Arch::X86, Arch::ArmBe] {
        for (value, size) in [(u32::MAX as u64 + 1, 0), (0, u32::MAX as u64 + 1)] {
            let symbol = Sym { st_name: 0, st_info: 2, st_other: 0, st_shndx: 1, st_value: value, st_size: size };
            let entries = [(symbol, b"name".as_slice())];
            let mut tail = vec![0xa5; expected(arch, &entries, false).len()];
            assert!(render(arch, &entries, false, false, &mut tail).is_err());
        }
    }
}

#[test]
fn unnamed_section_units_preserve_empty_file_scope_name_offsets() {
    use bald_elf_types::{SHN_ABS, STT_FILE, STT_SECTION};
    for arch in [Arch::X86_64, Arch::S390x, Arch::X86, Arch::ArmBe] {
        for extended in [false, true] {
            let file = Sym { st_name: 0, st_info: STT_FILE, st_other: 0, st_shndx: SHN_ABS, st_value: 0, st_size: 0 };
            let section = Sym {
                st_name: 0x12345,
                st_info: STT_SECTION,
                st_other: 0,
                st_shndx: if extended { SHN_XINDEX } else { 7 },
                st_value: 0x4321,
                st_size: 0,
            };
            // render() produces two three-entry local units, followed by
            // named globals and a single-entry empty FILE scope unit.
            let entries = [
                (file, b"".as_slice()),
                (file, b""),
                (file, b""),
                (section, b""),
                (section, b""),
                (section, b""),
                (file, b"first"),
                (file, b"second"),
                (file, b""),
            ];
            let stride = if arch.is_32bit() { 16 } else { 24 };
            let mut wanted = expected(arch, &entries, extended);
            for index in 3..6 {
                wanted[(index + 1) * stride..(index + 1) * stride + 4].fill(0);
            }
            let mut actual = vec![0xa5; wanted.len()];
            for reused in [false, true] {
                render(arch, &entries, extended, reused, &mut actual).unwrap();
                assert_eq!(actual, wanted, "{arch:?} extended={extended} reused={reused}");
            }
            // Reuse must repair a stale zero FILE name offset, while the
            // section unit's zero names and extended identities stay intact.
            actual[stride..stride + 4].fill(0);
            render(arch, &entries, extended, true, &mut actual).unwrap();
            assert_eq!(actual, wanted, "repaired FILE scope {arch:?} extended={extended}");
        }
    }
}

#[test]
fn retained_section_symbols_have_no_name_in_every_encoding_and_reuse_path() {
    for arch in [Arch::X86_64, Arch::S390x, Arch::X86, Arch::ArmBe] {
        for extended in [false, true] {
            let symbol = Sym {
                st_name: 0x1234,
                st_info: bald_elf_types::STT_SECTION,
                st_other: 0,
                st_shndx: if extended { SHN_XINDEX } else { 5 },
                st_value: 0x400000,
                st_size: 0,
            };
            let entries = [(symbol, b"".as_slice()), (symbol, b"".as_slice())];
            let mut wanted = expected(arch, &entries, extended);
            let stride = if arch.is_32bit() { 16 } else { 24 };
            for index in 1..=entries.len() {
                wanted[index * stride..index * stride + 4].fill(0);
            }
            let mut actual = vec![0xa5; wanted.len()];
            render(arch, &entries, extended, false, &mut actual).unwrap();
            assert_eq!(actual, wanted, "{arch:?} extended={extended}");
            render(arch, &entries, extended, true, &mut actual).unwrap();
            assert_eq!(actual, wanted, "reused {arch:?} extended={extended}");
        }
    }
}

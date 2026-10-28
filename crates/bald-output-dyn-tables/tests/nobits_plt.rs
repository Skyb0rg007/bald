use bald_address_domains::{FileOffset, Lma};
use bald_elf_arch_dynamic::{plt_entry_size, plt0_size};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS, SHT_PROGBITS};
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{DynsymMap, PltSections};
use bald_output_dyn_tables::plt::{PltLayout, write};

fn section(name: &[u8], at: u64, address: u64, size: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: SHF_ALLOC | SHF_EXECINSTR,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 16,
        size,
        entsize: 0,
        addr: address,
        lma: Lma::new(address),
        offset: FileOffset::new(at),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

#[test]
fn each_omitted_stream_preserves_all_backed_streams_on_every_architecture() {
    let architectures = [
        Arch::X86_64,
        Arch::X86,
        Arch::Aarch64,
        Arch::Aarch64Be,
        Arch::Arm,
        Arch::ArmBe,
        Arch::Riscv64,
        Arch::Riscv64Be,
        Arch::Riscv32,
        Arch::Riscv32Be,
        Arch::LoongArch64,
        Arch::LoongArch32,
        Arch::Ppc32,
        Arch::Ppc64,
        Arch::Ppc64Be,
        Arch::Ppc64V1,
        Arch::S390x,
        Arch::Sparc64,
        Arch::M68k,
        Arch::Sh4,
        Arch::Sh4Be,
    ];
    let ids = [GlobalId::from_u32(0), GlobalId::from_u32(1)];
    let mut map = DynsymMap::default();
    map.insert(ids[0], DynamicSymbolId::from_u32(1));
    map.insert(ids[1], DynamicSymbolId::from_u32(2));
    for arch in architectures {
        // Variant1 exercises IBT/BTI/PAC, long ARM PLT and legacy PPC64.
        // Variant2 covers the retpoline PLT on both x86 word sizes.
        for variant in 0..=2 {
            let x86 = matches!(arch, Arch::X86_64 | Arch::X86);
            if variant == 2 && !x86 {
                continue;
            }
            let retpoline = variant == 2;
            let ibt = variant == 1 && (x86 || arch.is_aarch64());
            let pac = variant == 1 && arch.is_aarch64();
            let (header, entry) = if retpoline {
                bald_x86_retpoline::plt_geometry(arch == Arch::X86_64, false)
            } else if matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) {
                (bald_elf_ppc64::plt_header_size(2), 16)
            } else if arch == Arch::Ppc64V1 {
                (bald_elf_ppc64::v1_plt_header_size(2), 16)
            } else {
                (
                    if x86 && ibt {
                        if arch == Arch::X86_64 { 32 } else { 16 }
                    } else {
                        plt0_size(arch)
                    },
                    if x86 && ibt {
                        32
                    } else if arch.is_aarch64() && ibt {
                        24
                    } else if arch.is_arm() && variant == 1 {
                        20
                    } else {
                        plt_entry_size(arch)
                    },
                )
            };
            let code_size = header
                + 2 * entry
                + if matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) {
                    32 + if variant == 1 { 32 } else { 0 }
                } else {
                    0
                };
            let sections = vec![
                section(b".plt", 128, 0x20000, code_size),
                section(b".got.plt", 1024, 0x30000, 128),
                section(b".rela.plt", 2048, 0x40000, 128),
                section(b".dynamic", 3072, 0x50000, 32),
            ];
            let descriptions = PltSections {
                thumb: false,
                code: OutputSectionId::from_u32(0),
                got: OutputSectionId::from_u32(if arch == Arch::Sparc64 { 0 } else { 1 }),
                relocations: OutputSectionId::from_u32(2),
                header_size: header,
                entry_size: entry,
                ibt,
                pac,
                retpoline,
            };
            let layout = PltLayout {
                sections: Some(descriptions),
                reserved_got_plt: None,
                dynamic_sec: OutputSectionId::from_u32(3),
                symbols: &ids,
                dynsym_map: &map,
                got_addr: 0x30000,
                mark_plt: false,
                ppc64_power10_stubs: variant != 1,
                canonical_plts: None,
            };
            let mut expected = vec![0xa5; 4096];
            write(&mut expected, arch, &sections, true, layout).unwrap();
            for mask in 1..8 {
                for discarded in [false, true] {
                    let mut selected = sections.clone();
                    for (i, section) in selected.iter_mut().take(3).enumerate() {
                        if mask & (1 << i) != 0 {
                            section.sh_type = SHT_NOBITS;
                            section.offset = FileOffset::new(4090);
                            if discarded {
                                section.size = 0;
                            }
                        }
                    }
                    let mut actual = vec![0xa5; 4096];
                    write(&mut actual, arch, &selected, true, layout).unwrap();
                    for i in 0..3 {
                        if selected[i].is_nobits() {
                            continue;
                        }
                        let begin = sections[i].offset.get() as usize;
                        let end = begin + sections[i].size as usize;
                        assert_eq!(
                            &actual[begin..end],
                            &expected[begin..end],
                            "{arch:?}, variant={variant}, omitted={mask}, discarded={discarded}, stream={i}"
                        );
                    }
                    assert_eq!(
                        &actual[4080..],
                        &[0xa5; 16],
                        "omitted stream touched sentinel: {arch:?}/{mask}"
                    );
                }
            }
        }
    }
}

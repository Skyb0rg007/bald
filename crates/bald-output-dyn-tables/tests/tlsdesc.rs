use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{DynsymMap, PltSections};
use bald_output_dyn_tables::plt::{PltLayout, tlsdesc_address, write};

fn section(name: &[u8], offset: u64, addr: u64, size: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: SHF_ALLOC | SHF_EXECINSTR,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 16,
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

fn sections(split: bool) -> PltSections {
    PltSections {
        lazy: split.then_some(OutputSectionId::from_u32(4)),
        code: OutputSectionId::from_u32(0),
        got: OutputSectionId::from_u32(1),
        relocations: OutputSectionId::from_u32(2),
        header_size: if split { 0 } else { 16 },
        entry_size: 16,
        ibt: split,
        header_ibt: split,
        pac: false,
        retpoline: false,
        thumb: false,
        tlsdesc: true,
    }
}

#[test]
fn descriptor_resolver_preserves_rax_and_reaches_both_loader_words() {
    for split in [false, true] {
        let mut output = [0xa5; 512];
        let map = DynsymMap::default();
        let outsecs = [
            section(b".plt.sec", 0, 0x1000, 32),
            section(b".got.plt", 64, 0x5000, 24),
            section(b".rela.plt", 96, 0x6000, 24),
            section(b".dynamic", 120, 0x7000, 16),
            section(b".plt", 160, 0x2000, 32),
        ];
        let entries = sections(split);
        let layout = PltLayout {
            sections: Some(entries),
            reserved_got_plt: None,
            dynamic_sec: OutputSectionId::from_u32(3),
            symbols: &[],
            dynsym_map: &map,
            got_addr: 0x4000,
            mark_plt: false,
            tlsdesc_got: 0x4fe0,
            ppc64_power10_stubs: false,
            canonical_plts: None,
            lld: false,
            thunk_targets: &[],
        };
        write(&mut output, Arch::X86_64, &outsecs, true, layout).unwrap();
        let section = &outsecs[entries.lazy.unwrap_or(entries.code)];
        let stub = &output[section.offset.get() as usize + 16..section.offset.get() as usize + 32];
        assert_eq!(&stub[..6], &[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x35]);
        assert_eq!(&stub[10..12], &[0xff, 0x25]);
        let address = tlsdesc_address(&outsecs, entries, 0);
        assert_eq!(address, section.addr + 16);
        let displacement = |start| i32::from_le_bytes(stub[start..start + 4].try_into().unwrap()) as i64;
        assert_eq!(address.wrapping_add_signed(10 + displacement(6)), 0x5008);
        assert_eq!(address.wrapping_add_signed(16 + displacement(12)), 0x4fe0);
        // Neither operation changes %rax, the descriptor ABI's argument.
        for (got, slot) in [(0x9000_0000, 0x4fe0), (0x5000, 0x9000_0000)] {
            let mut bad = outsecs.clone();
            bad[1].addr = got;
            let mut untouched = [0xa5; 512];
            assert!(
                write(&mut untouched, Arch::X86_64, &bad, true, PltLayout { tlsdesc_got: slot, ..layout }).is_err()
            );
            assert_eq!(untouched, [0xa5; 512]);
        }
    }
}

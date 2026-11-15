use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use bald_layout_builtin_segments::empty_starts;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn output(name: &[u8], size: u64, flags: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags,
        size,
        sh_type: 1,
        align: 8,
        mbind_node: 0,
        script_command: None,
        entsize: 0,
        addr: 0,
        lma: Default::default(),
        offset: Default::default(),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}
#[test]
fn empty_starts_follow_statements_and_skip_unmapped_empty_outputs() {
    let outputs = [
        output(b".text", 8, SHF_ALLOC | SHF_EXECINSTR),
        output(b".data", 0, SHF_ALLOC | SHF_WRITE),
        output(b".bss", 64, SHF_ALLOC | SHF_WRITE),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(2)];
    assert_eq!(empty_starts(&[(".data".into(), 0x20000000)], &outputs, &order), [(1, 0x20000000)]);
    for starts in [
        [(".rodata".into(), 0x10000000), (".data".into(), 0x20000000)],
        [(".data".into(), 0x20000000), (".rodata".into(), 0x10000000)],
    ] {
        assert_eq!(empty_starts(&starts, &outputs, &order), [(1, 0x20000000)]);
    }
    assert!(empty_starts(&[(".data".into(), 3)], &outputs, &order[..1]).is_empty());
}
#[test]
fn real_sections_and_readonly_successors_preserve_statement_order() {
    let outputs = [
        output(b".eh_frame", 8, SHF_ALLOC),
        output(b".data", 8, SHF_ALLOC | SHF_WRITE),
        output(b".bss", 64, SHF_ALLOC | SHF_WRITE),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    assert!(empty_starts(&[(".data".into(), 3)], &outputs, &order).is_empty());
    assert_eq!(empty_starts(&[(".rodata".into(), 3)], &outputs, &order), [(0, 3)]);
    assert!(empty_starts(&[(".custom".into(), 3)], &outputs, &order).is_empty());
}

#[test]
fn empty_text_reaches_nobits_and_later_statements_override_in_script_order() {
    let outputs = [output(b".text", 0, SHF_ALLOC | SHF_EXECINSTR), output(b".bss", 64, SHF_ALLOC | SHF_WRITE)];
    let order = [OutputSectionId::from_u32(1)];
    assert_eq!(empty_starts(&[(".text".into(), 0x8000000)], &outputs, &order), [(0, 0x8000000)]);
    for starts in [
        [(".text".into(), 1), (".rodata".into(), 2), (".data".into(), 3)],
        [(".data".into(), 3), (".text".into(), 1), (".rodata".into(), 2)],
        [(".rodata".into(), 2), (".data".into(), 3), (".text".into(), 1)],
    ] {
        assert_eq!(empty_starts(&starts, &outputs, &order), [(0, 3)]);
    }
    assert!(empty_starts(&[(".text".into(), 1)], &outputs, &[]).is_empty());
}
#[test]
fn real_text_and_nonallocated_successors_do_not_inherit_an_empty_text_start() {
    let outputs = [output(b".text", 8, SHF_ALLOC | SHF_EXECINSTR), output(b".bss", 64, SHF_ALLOC | SHF_WRITE)];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    assert!(empty_starts(&[(".text".into(), 1)], &outputs, &order).is_empty());
    let debug = [output(b".debug_info", 64, 0)];
    assert!(empty_starts(&[(".text".into(), 1)], &debug, &order[..1]).is_empty());
}

#[test]
fn readonly_to_writable_inheritance_replays_data_alignment_only() {
    use bald_args_elf::Magic;
    use bald_elf_types::Arch;
    use bald_layout_builtin_segments::empty_starts_with_cursor;
    use bald_layout_control::SeparateCode;
    use bald_layout_user_placement::empty_data::Cursor;
    let writable = [output(b".bss", 64, SHF_ALLOC | SHF_WRITE)];
    let readonly = [output(b".eh_frame", 8, SHF_ALLOC)];
    let order = [OutputSectionId::from_u32(0)];
    for separate in [SeparateCode::Code, SeparateCode::Off] {
        let cursor = Some(Cursor { arch: Arch::X86_64, magic: Magic::Normal, separate, page: 4096, common_page: 4096 });
        let start = [(".rodata".into(), 0x20000003)];
        assert_eq!(empty_starts_with_cursor(&start, &writable, &order, cursor), [(0, 0x20001003)]);
        assert!(empty_starts_with_cursor(&start, &readonly, &order, cursor).is_empty());
        assert_eq!(
            empty_starts_with_cursor(&[(".data".into(), 0x20000003)], &writable, &order, cursor),
            [(0, 0x20000003)]
        );
        assert_eq!(
            empty_starts_with_cursor(&[(".rodata".into(), 0x20000000)], &writable, &order, cursor),
            [(0, 0x20000000)]
        );
        assert_eq!(
            empty_starts_with_cursor(&[(".rodata".into(), 0x20000003), (".data".into(), 9)], &writable, &order, cursor),
            [(0, 9)]
        );
    }
}
#[test]
fn readonly_physical_alignment_keeps_magic_headerless_and_other_arch_controls() {
    use bald_args_elf::Magic;
    use bald_elf_types::{Arch, PF_R, PF_W};
    use bald_layout_builtin_segments::{BuiltinLayout, layout_reusing};
    use bald_layout_control::{LayoutControl, SeparateCode};
    use bald_layout_placement::Segment;
    for (arch, magic, headerless, expected) in [
        (Arch::X86_64, Magic::Normal, false, 0x20001020),
        (Arch::X86, Magic::Normal, false, 0x20001020),
        (Arch::X86_64, Magic::NMagic, false, 0x20000020),
        (Arch::X86_64, Magic::OMagic, false, 0x20000020),
        (Arch::X86_64, Magic::Normal, true, 0x20001020),
        (Arch::Aarch64, Magic::Normal, false, 0x20000020),
    ] {
        let mut section = output(b".bss", 64, SHF_ALLOC | SHF_WRITE);
        section.align = 32;
        section.sh_type = 8;
        let mut sections = [section];
        let mut segments = vec![Segment {
            flags: PF_R | PF_W,
            first: 0,
            last: 0,
            vaddr: 0,
            paddr: 0,
            offset: 0,
            filesz: 0,
            memsz: 0,
            align: 4096,
        }];
        layout_reusing(
            BuiltinLayout {
                outsecs: &mut sections,
                order: &[OutputSectionId::from_u32(0)],
                segments: &mut segments,
                section_start: &[(".rodata".into(), 0x20000003)],
                control: &LayoutControl::default(),
                arch,
                magic,
                now: false,
                got_plt_header: 0,
                script_addresses: None,
                scriptless: true,
                base: &mut 0x400000,
                page: 4096,
                bss_word: arch.word_size(),
                relro_enabled: false,
                headerless,
                separate: SeparateCode::Code,
                headers_apart: false,
                ld_relro: false,
                gnu_insert: None,
                vaddr: &mut 0x4000b0,
                off: &mut 0xb0,
                relro_start: &mut None,
                relro_end: &mut 0,
                relro_pin: None,
            },
            None,
        )
        .unwrap();
        assert_eq!(sections[0].addr, expected, "{arch:?}/{magic:?}/headerless={headerless}");
    }
}

#[test]
fn readonly_noop_predicate_uses_the_first_real_successor_and_exact_policy() {
    use bald_args_elf::Magic;
    use bald_elf_types::Arch;
    use bald_layout_builtin_segments::empty_rodata_start_ignored;
    let readonly = [output(b".eh_frame", 4, SHF_ALLOC), output(b".bss", 64, SHF_ALLOC | SHF_WRITE)];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    assert!(empty_rodata_start_ignored(&readonly, &order, (Arch::X86_64, Magic::Normal, false)));
    assert!(!empty_rodata_start_ignored(&readonly, &order, (Arch::X86_64, Magic::NMagic, false)));
    assert!(!empty_rodata_start_ignored(&readonly, &order, (Arch::X86_64, Magic::Normal, true)));
    assert!(!empty_rodata_start_ignored(&readonly, &order, (Arch::Aarch64, Magic::Normal, false)));
    assert!(!empty_rodata_start_ignored(&readonly, &[], (Arch::X86_64, Magic::Normal, false)));
    let writable = [output(b".data", 4, SHF_ALLOC | SHF_WRITE), output(b".eh_frame", 4, SHF_ALLOC)];
    assert!(!empty_rodata_start_ignored(&writable, &order, (Arch::X86_64, Magic::Normal, false)));
    let real_rodata = [output(b".rodata", 4, SHF_ALLOC), output(b".eh_frame", 4, SHF_ALLOC)];
    assert!(!empty_rodata_start_ignored(&real_rodata, &order, (Arch::X86_64, Magic::Normal, false)));
}

#[test]
fn low_code_keeps_headers_separate_when_a_page_is_available_below_it() {
    use bald_elf_types::{PF_R, PF_W, PF_X};
    use bald_layout_builtin_segments::headers_apart;
    use bald_layout_control::LayoutControl;
    use bald_layout_placement::Segment;
    let header_size = 64 + 5 * 56;
    for (permissions, expected) in [
        (PF_R, [false, false, false, false]),
        (PF_R | PF_W, [false, false, false, false]),
        (PF_R | PF_X, [false, true, true, true]),
    ] {
        let flags = SHF_ALLOC
            | if permissions & PF_W != 0 { SHF_WRITE } else { 0 }
            | if permissions & PF_X != 0 { SHF_EXECINSTR } else { 0 };
        let outputs = [
            output(b".note.x", 20, SHF_ALLOC),
            output(b".text", 1, SHF_ALLOC | SHF_EXECINSTR),
            output(b".foo", 4, flags),
        ];
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
        let segments: Vec<_> = [PF_R, PF_R | PF_X, permissions]
            .iter()
            .enumerate()
            .map(|(i, &flags)| Segment {
                flags,
                first: i,
                last: i,
                vaddr: 0,
                paddr: 0,
                offset: 0,
                filesz: 0,
                memsz: 0,
                align: 0,
            })
            .collect();
        for ((page, address), expected) in
            [(0x200000, 0x7c00), (4096, 0x300000), (4096, 0x300000 + header_size - 1), (4096, 0x300000 + header_size)]
                .into_iter()
                .zip(expected)
        {
            assert_eq!(
                headers_apart(
                    &segments,
                    &outputs,
                    &order,
                    (&[(".foo".into(), address)], &LayoutControl::default(), true, true),
                    0x400000,
                    page
                ),
                expected,
                "permissions={permissions} page={page:#x} address={address:#x}",
            );
        }
    }
}

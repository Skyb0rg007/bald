use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_script_phdr::{DeclaredPhdrInputs, declared_phdrs, phdr_count, phdr_members};
use bald_layout_script_state::ScriptSymbols;
use bald_script_sections::Sections;

fn script(declarations: &str, tags: &str, lld: bool) -> Sections {
    bald_script_parse::parse_linking_for(
        &format!("PHDRS {{ {declarations} }} SECTIONS {{ .text : {{ BYTE(1) }} {tags} }}"),
        None,
        false,
        lld,
    )
    .unwrap()
    .sections
    .unwrap()
}
fn output(offset: u64) -> OutputSection {
    OutputSection {
        name: b".text".to_vec().into_boxed_slice(),
        flags: 6,
        sh_type: 1,
        script_command: std::num::NonZeroU32::new(1),
        align: 4,
        size: 12,
        entsize: 0,
        addr: 0x400000,
        lma: 0x400000,
        offset,
        rank: 0,
        inputs: 1,
        script_name_primary: true,
        backend_metadata: 0,
        script_input_policy: 0,
    }
}
fn load(offset: u64) -> Segment {
    Segment {
        flags: 5,
        first: 0,
        last: 0,
        vaddr: 0x400000,
        paddr: 0x400000,
        offset,
        filesz: 12,
        memsz: 12,
        align: 4096,
    }
}
const ORDER: [OutputSectionId; 1] = [OutputSectionId::from_u32(0)];

#[test]
fn duplicate_gnu_names_hold_members_and_keep_separate_file_ranges() {
    let sections = script(
        "text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7);",
        ":text",
        false,
    );
    let outputs = [output(8192)];
    assert_eq!(
        phdr_members(&sections, &outputs, &ORDER).unwrap(),
        [vec![0], vec![0]]
    );
    let loads = [load(4096), load(8192)];
    let phdrs = declared_phdrs(&DeclaredPhdrInputs {
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &loads,
        symbols: ScriptSymbols {
            values: &Default::default(),
            sections: &Default::default(),
        },
        object_symbols: &Default::default(),
        headers_size: 176,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: false,
        relro: None,
    })
    .unwrap()
    .0;
    assert_eq!(
        phdrs
            .iter()
            .map(|p| (p.p_offset, p.p_filesz, p.p_memsz, p.p_flags))
            .collect::<Vec<_>>(),
        [(4096, 12, 12, 5), (8192, 12, 12, 7)]
    );
}

#[test]
fn lld_uses_first_duplicate_name_and_omits_unused_loads() {
    for declarations in [
        "text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7);",
        "text PT_LOAD FLAGS(5); other PT_LOAD;",
    ] {
        let sections = script(declarations, ":text", true);
        let outputs = [output(4096)];
        assert_eq!(
            phdr_members(&sections, &outputs, &ORDER).unwrap(),
            [vec![0], vec![]]
        );
        assert_eq!(phdr_count(&sections, &outputs, &ORDER).unwrap(), 1);
        let phdrs = declared_phdrs(&DeclaredPhdrInputs {
            sections: &sections,
            output_sections: &outputs,
            order: &ORDER,
            load_segments: &[load(4096)],
            symbols: ScriptSymbols {
                values: &Default::default(),
                sections: &Default::default(),
            },
            object_symbols: &Default::default(),
            headers_size: 120,
            page_size: 4096,
            arch: bald_elf_types::Arch::X86_64,
            lld: true,
            relro: None,
        })
        .unwrap()
        .0;
        assert_eq!(phdrs.len(), 1);
        assert_eq!((phdrs[0].p_offset, phdrs[0].p_flags), (4096, 5));
    }
}

#[test]
fn lld_last_load_tag_wins_without_discarding_nonload_membership() {
    let sections = script("a PT_LOAD; meta PT_NULL; b PT_LOAD;", ":a :meta :b", true);
    assert_eq!(
        phdr_members(&sections, &[output(4096)], &ORDER).unwrap(),
        [vec![], vec![0], vec![0]]
    );
    assert_eq!(phdr_count(&sections, &[output(4096)], &ORDER).unwrap(), 2);
}

#[test]
fn backwards_gnu_at_retains_physical_extent_and_moves_file_payload() {
    let sections = script("text PT_LOAD AT(0) FLAGS(5);", ":text", false);
    let mut outputs = [output(4096)];
    let mut headers = declared_phdrs(&DeclaredPhdrInputs {
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &[load(4096)],
        symbols: ScriptSymbols {
            values: &Default::default(),
            sections: &Default::default(),
        },
        object_symbols: &Default::default(),
        headers_size: 120,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: false,
        relro: None,
    })
    .unwrap()
    .0;
    let mut end = 4108;
    bald_layout_script_phdr::apply_at_padding(
        &sections,
        &mut outputs,
        &ORDER,
        &mut headers,
        &mut end,
    )
    .unwrap();
    assert_eq!(
        (
            headers[0].p_offset,
            headers[0].p_vaddr,
            headers[0].p_paddr,
            headers[0].p_filesz,
            headers[0].p_memsz
        ),
        (4096, 0x400000, 0, 0x40000c, 0x40000c)
    );
    assert_eq!(outputs[0].offset, 0x401000);
    assert_eq!(end, 0x40100c);
}

#[test]
fn unused_gnu_load_starts_after_the_program_header_table() {
    let sections = script(
        "text PT_LOAD FLAGS(5); unused PT_LOAD FLAGS(7);",
        ":text",
        false,
    );
    let outputs = [output(4096)];
    let headers = declared_phdrs(&DeclaredPhdrInputs {
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &[load(4096)],
        symbols: ScriptSymbols {
            values: &Default::default(),
            sections: &Default::default(),
        },
        object_symbols: &Default::default(),
        headers_size: 176,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: false,
        relro: None,
    })
    .unwrap()
    .0;
    assert_eq!(
        (headers[1].p_offset, headers[1].p_filesz, headers[1].p_memsz),
        (176, 0, 0)
    );
}

#[test]
fn default_prefix_joins_later_load_tags_only_when_they_are_referenced() {
    for extra in [false, true] {
        let text = format!(
            "PHDRS {{ text PT_LOAD FLAGS(5); other PT_LOAD FLAGS(7); }} SECTIONS {{ .text : {{ }} :text {} }}",
            if extra {
                ".extra 0x601000 : { BYTE(31) } :other"
            } else {
                ""
            },
        );
        let mut sections = bald_script_parse::parse(&text).unwrap().sections.unwrap();
        sections.default_precedes = true;
        let mut prefix = output(4096);
        prefix.addr = 0x401000;
        prefix.lma = prefix.addr;
        prefix.script_command = None;
        let mut outputs = vec![prefix];
        if extra {
            let mut appended = output(8192);
            appended.name = b".extra".to_vec().into_boxed_slice();
            appended.size = 1;
            appended.addr = 0x601000;
            appended.lma = appended.addr;
            appended.script_command = std::num::NonZeroU32::new(2);
            outputs.push(appended);
        }
        let order: Vec<_> = (0..outputs.len())
            .map(OutputSectionId::from_usize_unchecked)
            .collect();
        assert_eq!(
            phdr_members(&sections, &outputs, &order).unwrap(),
            if extra {
                vec![vec![0], vec![0, 1]]
            } else {
                vec![vec![0], vec![]]
            }
        );
    }
}

#[test]
fn load_memory_extent_uses_placed_lmas_instead_of_output_order() {
    let mut sections = bald_script_parse::parse(
        "PHDRS { text PT_LOAD FLAGS(5); other PT_LOAD FLAGS(7); } SECTIONS { .text : { } :text .extra 0x601000 : { BYTE(31) } :other }",
    ).unwrap().sections.unwrap();
    sections.default_precedes = true;
    let mut text = output(0x7a4a000);
    text.addr = 0x8049000;
    text.lma = text.addr;
    text.script_command = None;
    let mut extra = output(4096);
    extra.name = b".extra".to_vec().into_boxed_slice();
    extra.size = 1;
    extra.addr = 0x601000;
    extra.lma = extra.addr;
    extra.script_command = std::num::NonZeroU32::new(2);
    let outputs = [text, extra];
    let length = 0x804900c - 0x601000;
    let mut text_segment = load(0x7a4a000);
    text_segment.vaddr = 0x8049000;
    text_segment.paddr = text_segment.vaddr;
    let loads = [
        Segment {
            flags: 7,
            first: 0,
            last: 1,
            vaddr: 0x601000,
            paddr: 0x601000,
            offset: 4096,
            filesz: length,
            memsz: length,
            align: 4096,
        },
        text_segment,
    ];
    let headers = declared_phdrs(&DeclaredPhdrInputs {
        sections: &sections,
        output_sections: &outputs,
        order: &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
        load_segments: &loads,
        symbols: ScriptSymbols {
            values: &Default::default(),
            sections: &Default::default(),
        },
        object_symbols: &Default::default(),
        headers_size: 116,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86,
        lld: false,
        relro: None,
    })
    .unwrap()
    .0;
    assert_eq!(headers[1].p_filesz, length);
    assert_eq!(headers[1].p_memsz, length);
}

#[test]
fn missing_gnu_regions_return_warnings_for_the_callers_diagnostic_policy() {
    let sections = script("text PT_LOAD FLAGS(5 + ORIGIN(missing));", ":text", false);
    let outputs = [output(4096)];
    let symbols = ScriptSymbols {
        values: &Default::default(),
        sections: &Default::default(),
    };
    let (headers, warnings) = declared_phdrs(&DeclaredPhdrInputs {
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &[load(4096)],
        symbols,
        object_symbols: &Default::default(),
        headers_size: 120,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: false,
        relro: None,
    })
    .unwrap();
    assert_eq!(headers[0].p_flags, 5);
    assert_eq!(warnings, ["memory region `missing` not declared"]);
    let partial = bald_layout_script_phdr::validate_relocatable_flags(
        &sections,
        &outputs,
        symbols,
        &Default::default(),
        4096,
        bald_elf_types::Arch::X86_64,
    )
    .unwrap();
    assert_eq!(partial, warnings);
}

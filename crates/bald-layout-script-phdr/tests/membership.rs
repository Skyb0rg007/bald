use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_script_phdr::{DeclaredPhdrInputs, declared_phdrs, phdr_count};
use bald_layout_script_phdr_members::phdr_members;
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
        mbind_node: 0,
        name: b".text".to_vec().into_boxed_slice(),
        flags: 6,
        sh_type: 1,
        script_command: std::num::NonZeroU32::new(1),
        align: 4,
        size: 12,
        entsize: 0,
        addr: 0x400000,
        lma: Lma::new(0x400000),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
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
fn forward_membership_skips_rejected_descriptions() {
    for (constraint, writable) in [("ONLY_IF_RW", false), ("ONLY_IF_RO", true)] {
        for tag in ["bad", "NONE"] {
            let sections = bald_script_parse::parse_linking_for(
                &format!(
                    "PHDRS {{ bad PT_LOAD; good PT_LOAD; }} SECTIONS {{ \
                     .drop : {constraint} {{ *(.input) }} :{tag} \
                     .text : {{ *(.text) }} .data : {{ *(.data) }} :good }}"
                ),
                None,
                false,
                false,
            )
            .unwrap()
            .sections
            .unwrap();
            sections.decide_constraints(&[(writable, vec![0])]);
            assert!(sections.dropped(0));
            let mut text = output(4096);
            text.script_command = std::num::NonZeroU32::new(2);
            assert_eq!(phdr_members(&sections, &[text], &ORDER).unwrap(), [vec![], vec![0]]);
        }
    }
}

#[test]
fn implicit_processor_headers_follow_the_target_not_shared_section_numbers() {
    use bald_elf_types::Arch;
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    for arch in [Arch::Arm, Arch::ArmBe, Arch::Riscv32, Arch::Riscv64, Arch::Aarch64, Arch::X86_64] {
        for lld in [false, true] {
            let sections = script("text PT_LOAD;", ":text", lld);
            let mut attributes = output(8192);
            attributes.name = b".processor.attributes".to_vec().into_boxed_slice();
            attributes.sh_type = 0x7000_0003;
            attributes.flags = 0;
            attributes.script_command = None;
            let mut exidx = output(4108);
            exidx.name = b".ARM.exidx".to_vec().into_boxed_slice();
            exidx.sh_type = bald_elf_arm::SHT_ARM_EXIDX;
            exidx.flags = 2;
            exidx.script_command = None;
            let mut outputs = [output(4096), attributes, exidx];
            let count = phdr_count(&sections, &outputs, &order, arch).unwrap();
            let mut headers = declared_phdrs(&DeclaredPhdrInputs {
                anchors: &[],
                sections: &sections,
                output_sections: &outputs,
                order: &order,
                load_segments: &[load(4096)],
                symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
                object_symbols: &Default::default(),
                headers_size: 176,
                page_size: 4096,
                arch,
                lld,
                relro: None,
            })
            .unwrap()
            .0;
            let expected = if arch.is_arm() {
                vec![1, bald_elf_arm::PT_ARM_EXIDX]
            } else if arch.is_riscv() {
                vec![1, 0x7000_0003]
            } else {
                vec![1]
            };
            assert_eq!(headers.iter().map(|header| header.p_type).collect::<Vec<_>>(), expected);
            assert_eq!(headers.len() as u64, count);
            outputs[1].offset = FileOffset::new(12288);
            bald_layout_script_phdr::refresh_nonallocated(arch, Some(&sections), &outputs, &order, Some(&mut headers))
                .unwrap();
            if arch.is_riscv() {
                assert_eq!(headers.last().unwrap().p_offset, 12288);
            }
        }
    }
}

#[test]
fn duplicate_gnu_names_hold_members_and_keep_separate_file_ranges() {
    let sections = script("text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7);", ":text", false);
    let outputs = [output(8192)];
    assert_eq!(phdr_members(&sections, &outputs, &ORDER).unwrap(), [vec![0], vec![0]]);
    let loads = [load(4096), load(8192)];
    let phdrs = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &loads,
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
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
        phdrs.iter().map(|p| (p.p_offset, p.p_filesz, p.p_memsz, p.p_flags)).collect::<Vec<_>>(),
        [(4096, 12, 12, 5), (8192, 12, 12, 7)]
    );
}

#[test]
fn lld_uses_first_duplicate_name_and_omits_unused_loads() {
    for declarations in ["text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7);", "text PT_LOAD FLAGS(5); other PT_LOAD;"] {
        let sections = script(declarations, ":text", true);
        let outputs = [output(4096)];
        assert_eq!(phdr_members(&sections, &outputs, &ORDER).unwrap(), [vec![0], vec![]]);
        assert_eq!(phdr_count(&sections, &outputs, &ORDER, bald_elf_types::Arch::X86_64).unwrap(), 2);
        let phdrs = declared_phdrs(&DeclaredPhdrInputs {
            anchors: &[],
            sections: &sections,
            output_sections: &outputs,
            order: &ORDER,
            load_segments: &[load(4096)],
            symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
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
fn lld_last_load_controls_placement_without_discarding_any_membership() {
    let sections = script("a PT_LOAD; meta PT_NULL; b PT_LOAD;", ":a :meta :b", true);
    assert_eq!(phdr_members(&sections, &[output(4096)], &ORDER).unwrap(), [vec![0], vec![0], vec![0]]);
    assert_eq!(phdr_count(&sections, &[output(4096)], &ORDER, bald_elf_types::Arch::X86_64).unwrap(), 3);
    for (tags, owner) in [(":a :meta :b", 2), (":b :meta :a", 0), (":a :b :a", 0), (":b :a :b", 2)] {
        let sections = script("a PT_LOAD; meta PT_NULL; b PT_LOAD;", tags, true);
        let groups = bald_layout_script_phdr::load_groups(&sections, &[output(4096)], &ORDER, &[]).unwrap();
        assert_eq!(groups, [(owner, vec![(0, 0)])]);
        let phdrs = declared_phdrs(&DeclaredPhdrInputs {
            anchors: &[],
            sections: &sections,
            output_sections: &[output(4096)],
            order: &ORDER,
            load_segments: &[load(4096)],
            symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
            object_symbols: &Default::default(),
            headers_size: 232,
            page_size: 4096,
            arch: bald_elf_types::Arch::X86_64,
            lld: true,
            relro: None,
        })
        .unwrap()
        .0;
        assert_eq!(phdrs.len(), 3);
        for index in [0, 2] {
            assert_eq!((phdrs[index].p_offset, phdrs[index].p_vaddr, phdrs[index].p_filesz), (4096, 0x400000, 12));
        }
    }
}

#[test]
fn backwards_gnu_at_retains_physical_extent_and_moves_file_payload() {
    let sections = script("text PT_LOAD AT(0) FLAGS(5);", ":text", false);
    let mut outputs = [output(4096)];
    let mut headers = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &[load(4096)],
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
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
    bald_layout_script_phdr::apply_at_padding(&sections, &mut outputs, &ORDER, &[], &mut headers, &mut end).unwrap();
    assert_eq!(
        (headers[0].p_offset, headers[0].p_vaddr, headers[0].p_paddr, headers[0].p_filesz, headers[0].p_memsz),
        (4096, 0x400000, 0, 0x40000c, 0x40000c)
    );
    assert_eq!(outputs[0].offset, FileOffset::new(0x401000));
    assert_eq!(end, 0x40100c);
}

#[test]
fn unused_gnu_load_starts_after_the_program_header_table() {
    let sections = script("text PT_LOAD FLAGS(5); unused PT_LOAD FLAGS(7);", ":text", false);
    let outputs = [output(4096)];
    let headers = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &sections,
        output_sections: &outputs,
        order: &ORDER,
        load_segments: &[load(4096)],
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
        object_symbols: &Default::default(),
        headers_size: 176,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: false,
        relro: None,
    })
    .unwrap()
    .0;
    assert_eq!((headers[1].p_offset, headers[1].p_filesz, headers[1].p_memsz), (176, 0, 0));
}

#[test]
fn default_prefix_joins_later_load_tags_only_when_they_are_referenced() {
    for extra in [false, true] {
        let text = format!(
            "PHDRS {{ text PT_LOAD FLAGS(5); other PT_LOAD FLAGS(7); }} SECTIONS {{ .text : {{ }} :text {} }}",
            if extra { ".extra 0x601000 : { BYTE(31) } :other" } else { "" },
        );
        let mut sections = bald_script_parse::parse(&text).unwrap().sections.unwrap();
        sections.default_precedes = true;
        let mut prefix = output(4096);
        prefix.addr = 0x401000;
        prefix.lma = Lma::at_vma(prefix.addr);
        prefix.script_command = None;
        let mut outputs = vec![prefix];
        if extra {
            let mut appended = output(8192);
            appended.name = b".extra".to_vec().into_boxed_slice();
            appended.size = 1;
            appended.addr = 0x601000;
            appended.lma = Lma::at_vma(appended.addr);
            appended.script_command = std::num::NonZeroU32::new(2);
            outputs.push(appended);
        }
        let order: Vec<_> = (0..outputs.len()).map(OutputSectionId::from_usize_unchecked).collect();
        assert_eq!(
            phdr_members(&sections, &outputs, &order).unwrap(),
            if extra { vec![vec![0], vec![0, 1]] } else { vec![vec![0], vec![]] }
        );
    }
}

fn headers_for(
    sections: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    loads: &[Segment],
) -> Vec<bald_elf_abi::Phdr> {
    declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections,
        output_sections: outputs,
        order,
        load_segments: loads,
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
        object_symbols: &Default::default(),
        headers_size: 176,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: sections.lld,
        relro: None,
    })
    .unwrap()
    .0
}

#[test]
fn unused_gnu_at_load_retains_the_payload_end_offset() {
    let sections = script("text PT_LOAD FLAGS(5); unused PT_LOAD AT(0x800000) FLAGS(7);", ":text", false);
    let headers = headers_for(&sections, &[output(4096)], &ORDER, &[load(4096)]);
    assert_eq!((headers[1].p_offset, headers[1].p_paddr), (4108, 0x800000));
}

#[test]
fn unused_lld_nonload_header_has_zero_alignment() {
    let sections = script("text PT_LOAD FLAGS(5); text PT_NOTE FLAGS(4);", ":text", true);
    let headers = headers_for(&sections, &[output(4096)], &ORDER, &[load(4096)]);
    assert_eq!((headers[1].p_align, headers[1].p_filesz), (0, 0));
}

#[test]
fn lld_header_only_load_uses_the_page_before_the_first_payload() {
    let sections = script("text PT_LOAD FLAGS(5); unused PT_LOAD FILEHDR PHDRS FLAGS(4);", ":text", true);
    let headers = headers_for(&sections, &[output(4096)], &ORDER, &[load(4096)]);
    assert_eq!((headers[1].p_vaddr, headers[1].p_paddr, headers[1].p_filesz), (0x3ff000, 0x3ff000, 176));
}

#[test]
fn load_memory_extent_follows_physical_group_order() {
    let sections = bald_script_parse::parse(
        "PHDRS { text PT_LOAD FLAGS(5); } SECTIONS { .text : { BYTE(1) } :text .extra : { BYTE(31) } :text }",
    )
    .unwrap()
    .sections
    .unwrap();
    let mut high = output(8192);
    high.addr = 0x401000;
    high.lma = Lma::at_vma(high.addr);
    let mut low = output(4096);
    low.name = b".extra".to_vec().into_boxed_slice();
    low.size = 1;
    low.script_command = std::num::NonZeroU32::new(2);
    let mut segment = load(4096);
    segment.filesz = 4108;
    segment.memsz = 4108;
    let headers =
        headers_for(&sections, &[high, low], &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)], &[segment]);
    assert_eq!(headers[0].p_memsz, 4108);
}

#[test]
fn physical_load_holes_survive_independent_virtual_region_placement() {
    for nobits in [false, true] {
        let sections = bald_script_parse::parse(
            "PHDRS { text PT_LOAD FLAGS(5); aux PT_NULL; } MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x200000 rom : ORIGIN = 0x800000, LENGTH = 0x200000 } SECTIONS { .text : { *(.text) } >ram :text /DISCARD/ : { *(.data .bss .ov1 .ov2) } .probe 0x500000 : { *(.probe) } AT>rom }",
        ).unwrap().sections.unwrap();
        let text = output(4096);
        let mut probe = output(0x401000);
        probe.name = b".probe".to_vec().into_boxed_slice();
        probe.flags = 3;
        probe.size = 1;
        probe.align = 1;
        probe.addr = 0x500000;
        probe.lma = Lma::new(0x800000);
        probe.sh_type = if nobits { 8 } else { 1 };
        probe.script_command = std::num::NonZeroU32::new(3);
        let mut segment = load(4096);
        segment.last = 1;
        segment.filesz = if nobits { 12 } else { 0x400001 };
        segment.memsz = 0x100001;
        let headers = headers_for(
            &sections,
            &[text, probe],
            &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
            &[segment],
        );
        assert_eq!(headers[0].p_memsz, 0x400001, "nobits={nobits}");
        assert!(headers[0].p_filesz <= headers[0].p_memsz);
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
    text.lma = Lma::at_vma(text.addr);
    text.script_command = None;
    let mut extra = output(4096);
    extra.name = b".extra".to_vec().into_boxed_slice();
    extra.size = 1;
    extra.addr = 0x601000;
    extra.lma = Lma::at_vma(extra.addr);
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
        anchors: &[],
        sections: &sections,
        output_sections: &outputs,
        order: &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
        load_segments: &loads,
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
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
    let symbols = ScriptSymbols { values: &Default::default(), sections: &Default::default() };
    let (headers, warnings) = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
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
    // A separate link starts a fresh warning observation.
    assert!(sections.lazy_warnings.take().is_empty());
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

#[test]
fn phdr_and_ordinary_missing_region_warnings_share_one_canonical_key() {
    for ordinary_first in [false, true] {
        let sections = script("text PT_LOAD FLAGS(5 + ORIGIN(missing));", ":text", false);
        if ordinary_first {
            sections.lazy_warnings.missing_region(b"missing");
        }
        let (_, messages) = declared_phdrs(&DeclaredPhdrInputs {
            anchors: &[],
            sections: &sections,
            output_sections: &[output(4096)],
            order: &ORDER,
            load_segments: &[load(4096)],
            symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
            object_symbols: &Default::default(),
            headers_size: 120,
            page_size: 4096,
            arch: bald_elf_types::Arch::X86_64,
            lld: false,
            relro: None,
        })
        .unwrap();
        sections.lazy_warnings.missing_region(b"missing");
        assert_eq!(messages.len() + sections.lazy_warnings.take().len(), 1);
    }
}

#[test]
fn physical_sort_uses_final_at_expressions_and_target_width() {
    use bald_elf_types::Arch;
    use bald_layout_script_phdr::{bases::load_addresses, load_groups_at};
    let sections = script("a PT_LOAD AT(base + SIZEOF(.text)); b PT_LOAD AT(0x100400000);", ":a :b", false);
    let values = [(b"base".to_vec(), 0x900000)].into_iter().collect();
    let symbols = ScriptSymbols { values: &values, sections: &Default::default() };
    for (arch, addresses, first) in
        [(Arch::X86_64, [Some(0x90000c), Some(0x100400000)], 0), (Arch::X86, [Some(0x90000c), Some(0x400000)], 1)]
    {
        let physical =
            load_addresses(&sections, &[output(4096)], symbols, &Default::default(), 176, 4096, arch).unwrap();
        assert_eq!(physical, addresses);
        assert_eq!(load_groups_at(&sections, &[output(4096)], &ORDER, &[], &physical).unwrap()[0].0, first);
    }
}

#[test]
fn lld_memory_extent_uses_all_virtual_members_with_distinct_load_owners() {
    let sections = bald_script_parse::parse_linking_for(
        "PHDRS { a PT_LOAD; b PT_LOAD; } SECTIONS {
            .text : AT(0x900000) { BYTE(1) } :a
            .data : AT(0xa00000) { LONG(2) } :a :b
        }",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = [output(4096), output(8192)];
    outputs[0].lma = Lma::new(0x900000);
    outputs[1].name = b".data".to_vec().into_boxed_slice();
    outputs[1].script_command = std::num::NonZeroU32::new(2);
    outputs[1].addr = 0x401000;
    outputs[1].lma = Lma::new(0xa00000);
    outputs[1].size = 4;
    outputs[1].flags = 3;
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    let phdrs = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &sections,
        output_sections: &outputs,
        order: &order,
        load_segments: &[load(4096), load(8192)],
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
        object_symbols: &Default::default(),
        headers_size: 176,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: true,
        relro: None,
    })
    .unwrap()
    .0;
    assert_eq!(phdrs.len(), 2);
    assert_eq!(
        (phdrs[0].p_offset, phdrs[0].p_paddr, phdrs[0].p_filesz, phdrs[0].p_memsz),
        (4096, 0x900000, 0x1004, 0x1004)
    );
    assert_eq!((phdrs[1].p_offset, phdrs[1].p_paddr, phdrs[1].p_filesz, phdrs[1].p_memsz), (8192, 0xa00000, 4, 4));
}

#[test]
fn only_gnu_inherits_load_at_for_overlapping_null_segment() {
    for lld in [false, true] {
        let sections = script("text PT_LOAD AT(0x900000); meta PT_NULL;", ":text :meta", lld);
        let mut out = output(4096);
        out.addr = 0x401000;
        // GNU placement has already applied PHDR AT to the section LMA.
        // LLD keeps it at the VMA and changes only the segment's paddr.
        out.lma = Lma::new(if lld { 0x401000 } else { 0x900000 });
        let mut mapped = load(4096);
        mapped.vaddr = 0x401000;
        mapped.paddr = 0x900000;
        let phdrs = declared_phdrs(&DeclaredPhdrInputs {
            anchors: &[],
            sections: &sections,
            output_sections: &[out],
            order: &ORDER,
            load_segments: &[mapped],
            symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
            object_symbols: &Default::default(),
            headers_size: 176,
            page_size: 4096,
            arch: bald_elf_types::Arch::X86_64,
            lld,
            relro: None,
        })
        .unwrap()
        .0;
        assert_eq!(phdrs[0].p_paddr, 0x900000);
        assert_eq!(phdrs[1].p_paddr, if lld { 0x401000 } else { 0x900000 });
        assert_eq!((phdrs[1].p_vaddr, phdrs[1].p_filesz, phdrs[1].p_memsz), (0x401000, 12, 12));
    }
}

#[test]
fn lld_last_load_owns_bytes_without_discarding_declared_membership() {
    let sections = script("a PT_LOAD; meta PT_NULL; b PT_LOAD;", ":a :meta :b", true);
    assert_eq!(phdr_members(&sections, &[output(4096)], &ORDER).unwrap(), [vec![0], vec![0], vec![0]]);
    assert_eq!(phdr_count(&sections, &[output(4096)], &ORDER, bald_elf_types::Arch::X86_64).unwrap(), 3);
    let owners = bald_layout_script_phdr_members::load_members_with_anchors(&sections, &[output(4096)], &ORDER, &[])
        .unwrap()
        .owners;
    assert_eq!(owners, [Some(2)]);
    let reversed = script("a PT_LOAD; meta PT_NULL; b PT_LOAD;", ":b :meta :a", true);
    let owners = bald_layout_script_phdr_members::load_members_with_anchors(&reversed, &[output(4096)], &ORDER, &[])
        .unwrap()
        .owners;
    assert_eq!(owners, [Some(0)]);
}

#[test]
fn lld_file_extents_include_the_gap_before_a_final_nobits_member() {
    for lld in [false, true] {
        for allocated in [false, true] {
            for nobits in [false, true] {
                let sections = bald_script_parse::parse_linking_for(
                    "PHDRS { meta PT_NULL; } SECTIONS { .text : { BYTE(1) } :meta .last : { BYTE(2) } :meta }",
                    None,
                    false,
                    lld,
                )
                .unwrap()
                .sections
                .unwrap();
                let mut first = output(0x100);
                first.size = 4;
                first.flags = if allocated { 2 } else { 0 };
                let mut last = output(0x128);
                last.name = b".last".to_vec().into_boxed_slice();
                last.script_command = std::num::NonZeroU32::new(2);
                last.addr += 0x28;
                last.lma = Lma::at_vma(last.addr);
                last.size = 4;
                last.flags = first.flags;
                last.sh_type = if nobits { 8 } else { 1 };
                let outputs = [first, last];
                let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
                let mut headers = headers_for(&sections, &outputs, &order, &[]);
                let expected = if !nobits {
                    0x2c
                } else if lld {
                    0x28
                } else {
                    4
                };
                assert_eq!(headers[0].p_offset, 0x100);
                assert_eq!(headers[0].p_filesz, expected, "lld={lld} allocated={allocated} nobits={nobits}");
                bald_layout_script_phdr::refresh_nonallocated(
                    bald_elf_types::Arch::X86_64,
                    Some(&sections),
                    &outputs,
                    &order,
                    Some(&mut headers),
                )
                .unwrap();
                assert_eq!(headers[0].p_filesz, expected, "after final nonallocated placement");
            }
        }
    }
}

#[test]
fn filehdr_only_empty_load_spans_the_table_only_in_gnu_mode() {
    for lld in [false, true] {
        let sections = script("head PT_LOAD FILEHDR; payload PT_LOAD;", ":payload", lld);
        let headers = headers_for(&sections, &[output(4096)], &ORDER, &[load(4096)]);
        let expected = if lld { 64 } else { 176 };
        assert_eq!(headers[0].p_offset, 0);
        assert_eq!(headers[0].p_filesz, expected);
        assert_eq!(headers[0].p_memsz, expected);
    }
}

#[test]
fn lld_empty_input_members_do_not_keep_an_empty_load() {
    let sections = script("text PT_LOAD;", ":text", true);
    let mut empty = output(4096);
    empty.size = 0;
    let (headers, _) = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &sections,
        output_sections: &[empty],
        order: &ORDER,
        load_segments: &[],
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
        object_symbols: &Default::default(),
        headers_size: 120,
        page_size: 4096,
        arch: bald_elf_types::Arch::X86_64,
        lld: true,
        relro: None,
    })
    .unwrap();
    assert!(headers.is_empty());
}

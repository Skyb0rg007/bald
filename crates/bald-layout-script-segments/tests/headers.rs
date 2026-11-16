use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{LldSegments, Paging, SegmentRules};
use bald_layout_script_segments::{SegmentPolicy, layout};

fn output(name: &[u8], addr: u64, flags: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.to_vec().into_boxed_slice(),
        flags,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 4,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn lld_headers_use_lowest_allocated_vma_instead_of_first_script_output() {
    for lld in [false, true] {
        for (data, size) in
            [(None, 4), (Some(0x400000), 4), (Some(0x4fff20), 4), (Some(0x600000), 4), (Some(0x400000), 0)]
        {
            for required in [false, true] {
                for headerless in [false, true] {
                    for separate in [false, true] {
                        let mut outputs = vec![output(b".text", 0x500123, 6)];
                        if let Some(addr) = data {
                            let mut data = output(b".data", addr, 3);
                            data.size = size;
                            outputs.push(data);
                        }
                        let order: Vec<_> = (0..outputs.len()).map(|i| OutputSectionId::from_u32(i as u32)).collect();
                        let mut script = bald_script_sections::Sections::default();
                        script.lld = lld;
                        let laid = layout(
                            &mut outputs,
                            &order,
                            120,
                            0x400000,
                            SegmentPolicy {
                                anchors: &[],
                                header_reserve: (0, 0),
                                physical: &[],
                                headerless,
                                page: 4096,
                                rules: SegmentRules {
                                    separate_code: separate,
                                    lld: LldSegments::when(lld, separate, None),
                                    paging: Paging::Demand,
                                },
                                load_headers: required,
                                script: &script,
                                regions: &[],
                                assigned_regions: &[],
                                relro_padding: None,
                                kept_empty: None,
                            },
                        )
                        .unwrap();
                        let minimum = if lld || size != 0 { data.unwrap_or(0x500123).min(0x500123) } else { 0x500123 };
                        // GNU sorts by physical address; its first section is the minimum too.
                        let mapped = !headerless && (minimum & 4095 >= 120 || required && !lld);
                        let headers = laid.segments.iter().find(|seg| seg.offset == 0);
                        assert_eq!(
                            headers.is_some(),
                            mapped,
                            "lld={lld} data={data:?} required={required} headerless={headerless} separate={separate}"
                        );
                        if lld && let Some(headers) = headers {
                            assert_eq!(headers.vaddr, (minimum - 120) & !4095);
                            assert_eq!(headers.paddr, headers.vaddr);
                        }
                        for out in outputs.iter().filter(|out| out.size != 0) {
                            let segment = laid
                                .segments
                                .iter()
                                .find(|seg| {
                                    seg.vaddr <= out.addr
                                        && out.addr + out.size <= seg.vaddr + seg.memsz
                                        && seg.offset <= out.offset.get()
                                        && out.offset.get() + out.size <= seg.offset + seg.filesz
                                })
                                .unwrap();
                            assert_eq!(out.addr - segment.vaddr, out.offset.get() - segment.offset);
                            assert_eq!(out.offset.get() & 4095, out.addr & 4095);
                            let permissions = if out.name.as_ref() == b".text" { 5 } else { 6 };
                            assert_eq!(segment.flags & permissions, permissions);
                            if lld {
                                assert_eq!(segment.flags, permissions);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn lld_removed_header_load_keeps_initial_file_table_reservation() {
    for (ehdr, phdr) in [(52, 32), (64, 56)] {
        for rosegment in [false, true] {
            for low in [0x80, 0x100, 0x123, 0x160] {
                // The final replay reserves two LOADs plus PHDR/STACK. LLVM
                // initially also created an empty R-header LOAD with rosegment.
                let headers = ehdr + 4 * phdr;
                let mut outputs = [output(b".text", 0x500000 + low, 6), output(b".data", 0x400000, 3)];
                let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
                let mut script = bald_script_sections::Sections::default();
                script.lld = true;
                let laid = layout(
                    &mut outputs,
                    &order,
                    headers,
                    0x400000,
                    SegmentPolicy {
                        anchors: &[],
                        header_reserve: (2, phdr),
                        physical: &[],
                        headerless: false,
                        page: 4096,
                        rules: SegmentRules {
                            separate_code: false,
                            lld: LldSegments::when(true, rosegment, None),
                            paging: Paging::Demand,
                        },
                        load_headers: false,
                        script: &script,
                        regions: &[],
                        assigned_regions: &[],
                        relro_padding: None,
                        kept_empty: None,
                    },
                )
                .unwrap();
                let initial = headers + u64::from(rosegment) * phdr;
                let expected = if low < initial { 4096 + low } else { low };
                assert_eq!(outputs[0].offset.get(), expected, "ehdr={ehdr} low={low:#x} rosegment={rosegment}");
                assert_eq!(laid.segments.len(), 2);
                assert!(laid.segments.iter().all(|segment| segment.offset != 0));
            }
        }
    }
}

#[test]
fn declared_lld_offsets_follow_sections_and_shared_first_members() {
    for middle in [":NONE", ":a"] {
        let parsed = bald_script_parse::parse_linking_for(
            &format!("PHDRS {{ a PT_LOAD FILEHDR PHDRS; b PT_LOAD; }} SECTIONS {{ .text : {{ *(.text) }} :a :b .rodata : {{ *(.rodata) }} {middle} .data : {{ *(.data) }} :b }}"),
            None, false, true,
        ).unwrap();
        let script = parsed.sections.unwrap();
        let mut outputs = [output(b".text", 0x100b0, 6), output(b".rodata", 0x100b4, 2), output(b".data", 0x100b8, 3)];
        for (i, o) in outputs.iter_mut().enumerate() {
            o.script_command = std::num::NonZeroU32::new(i as u32 + 1);
        }
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
        layout(
            &mut outputs,
            &order,
            176,
            0x10000,
            SegmentPolicy {
                anchors: &[],
                header_reserve: (0, 0),
                physical: &[],
                headerless: false,
                page: 4096,
                rules: SegmentRules {
                    separate_code: false,
                    lld: LldSegments::when(true, true, None),
                    paging: Paging::Demand,
                },
                load_headers: true,
                script: &script,
                regions: &[],
                assigned_regions: &[],
                relro_padding: None,
                kept_empty: None,
            },
        )
        .unwrap();
        assert_eq!(outputs.map(|o| o.offset.get()), [0xb0, 0xb4, 0xb8]);
    }
}

#[test]
fn later_lld_nobits_offsets_ignore_virtual_alignment_padding() {
    for segment in ["PT_LOAD", "PT_TLS", "PT_NULL"] {
        let script = bald_script_parse::parse_linking_for(
            &format!("PHDRS {{ a {segment}; }} SECTIONS {{ .one : {{ BYTE(1) }} :a .last : {{ BYTE(2) }} :a }}"),
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = [output(b".one", 0x1000, 3), output(b".last", 0x1010, 3)];
        for (i, section) in outputs.iter_mut().enumerate() {
            section.script_command = std::num::NonZeroU32::new(i as u32 + 1);
        }
        outputs[1].sh_type = 8;
        outputs[1].align = 16;
        outputs[1].size = 16;
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
        layout(
            &mut outputs,
            &order,
            120,
            0x1000,
            SegmentPolicy {
                anchors: &[],
                header_reserve: (0, 0),
                physical: &[],
                headerless: true,
                page: 4096,
                rules: SegmentRules {
                    separate_code: false,
                    lld: LldSegments::when(true, false, None),
                    paging: Paging::Demand,
                },
                load_headers: false,
                script: &script,
                regions: &[],
                assigned_regions: &[],
                relro_padding: None,
                kept_empty: None,
            },
        )
        .unwrap();
        assert_eq!(outputs[1].offset.get(), outputs[0].offset.get() + 4, "{segment}");
    }
}

#[test]
fn gnu_explicit_load_base_adjusts_initialized_sections_before_file_placement() {
    for physical in [0x900000, 0xa00000] {
        let script = bald_script_parse::parse_linking_for(
            "PHDRS { data PT_LOAD AT(0x900000); } SECTIONS { .data : { *(.data) } :data .next : { *(.next) } :data }",
            None,
            false,
            false,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = vec![output(b".data", 0x401000, 3), output(b".next", 0x401004, 3)];
        for (i, o) in outputs.iter_mut().enumerate() {
            o.script_command = std::num::NonZeroU32::new(i as u32 + 1);
        }
        outputs[1].lma = Lma::new(0x411004);
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
        let laid = layout(
            &mut outputs,
            &order,
            120,
            0x400000,
            SegmentPolicy {
                anchors: &[],
                header_reserve: (0, 0),
                physical: &[Some(physical)],
                headerless: false,
                page: 4096,
                rules: SegmentRules::gnu(false),
                load_headers: false,
                script: &script,
                regions: &[],
                assigned_regions: &[],
                relro_padding: None,
                kept_empty: None,
            },
        )
        .unwrap();
        assert_eq!(laid.segments[0].paddr, physical);
        assert_eq!(laid.segments[0].filesz, 8);
        assert_eq!(outputs[1].offset.get(), outputs[0].offset.get() + 4);
        assert_eq!(outputs[0].lma.get(), physical);
        assert_eq!(outputs[1].lma.get(), physical + 4);
        assert_eq!(laid.address_diagnostics.len(), 2);
    }
}

#[test]
fn lld_absent_selectors_do_not_split_loads_but_empty_inputs_and_symbols_do() {
    for (body, input, retained) in
        [("*(.plt.sec)", false, false), ("*(.custom)", true, true), ("marker = .;", false, true)]
    {
        let script = bald_script_parse::parse_linking_for(
            &format!("SECTIONS {{ .before : {{ *(.before) }} .middle : {{ {body} }} .after : {{ *(.after) }} }}"),
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs =
            [output(b".before", 0x10000, 6), output(b".middle", 0x10004, 3), output(b".after", 0x10004, 6)];
        for (i, section) in outputs.iter_mut().enumerate() {
            section.script_command = std::num::NonZeroU32::new(i as u32 + 1);
        }
        outputs[1].size = 0;
        if !input {
            outputs[1].inputs = bald_output_section_bits::HostedInputs::NONE;
        }
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
        let rules =
            SegmentRules { separate_code: false, lld: LldSegments::when(true, true, None), paging: Paging::Demand };
        assert_eq!(
            bald_layout_script_segments::lld::header_loads(&outputs, &order, rules, &script),
            if retained { 4 } else { 2 }
        );
        let laid = layout(
            &mut outputs,
            &order,
            0,
            0x10000,
            SegmentPolicy {
                anchors: &[],
                header_reserve: (0, 0),
                physical: &[],
                headerless: true,
                page: 4096,
                rules,
                load_headers: false,
                script: &script,
                regions: &[],
                assigned_regions: &[],
                relro_padding: None,
                kept_empty: None,
            },
        )
        .unwrap();
        assert_eq!(laid.segments.len(), if retained { 2 } else { 1 });
    }
}

#[test]
fn lld_nobits_to_loaded_keeps_rw_load_and_matches_header_prediction() {
    for lld in [false, true] {
        for tail_flags in [2, 3] {
            let mut script = bald_script_sections::Sections::default();
            script.lld = lld;
            let mut outputs =
                [output(b".data", 0x400100, 3), output(b".bss", 0x401000, 3), output(b".ldata", 0x402000, tail_flags)];
            outputs[1].sh_type = 8;
            outputs[1].size = 0x1000;
            let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
            let rules =
                SegmentRules { separate_code: false, lld: LldSegments::when(lld, true, None), paging: Paging::Demand };
            let predicted = bald_layout_script_segments::lld::header_loads(&outputs, &order, rules, &script);
            let laid = layout(
                &mut outputs,
                &order,
                0,
                0x400000,
                SegmentPolicy {
                    anchors: &[],
                    header_reserve: (0, 0),
                    physical: &[],
                    headerless: true,
                    page: 4096,
                    rules,
                    load_headers: false,
                    script: &script,
                    regions: &[],
                    assigned_regions: &[],
                    relro_padding: None,
                    kept_empty: None,
                },
            )
            .unwrap();
            let expected = if lld && tail_flags == 3 { 1 } else { 2 };
            assert_eq!(laid.segments.len(), expected, "lld={lld} tail_flags={tail_flags}");
            if lld {
                assert_eq!(predicted, expected as u64 + 1);
            }
            if lld && tail_flags == 3 {
                let segment = &laid.segments[0];
                assert_eq!(segment.flags, 6);
                assert_eq!(segment.filesz, segment.memsz);
                for section in &outputs {
                    assert!(section.addr + section.size <= segment.vaddr + segment.memsz);
                    if !section.is_nobits() {
                        assert_eq!(section.addr - segment.vaddr, section.offset.get() - segment.offset);
                    }
                }
            }
        }
    }
}

#[test]
fn insert_reflow_keeps_headers_for_page_aligned_code_and_low_nobits() {
    for lld in [false, true] {
        for rosegment in [false, true] {
            for nobits in [false, true] {
                let script = bald_script_parse::parse_linking_for(
                    "SECTIONS { .w : { LONG(7) } } INSERT AFTER .data;",
                    None,
                    false,
                    lld,
                )
                .unwrap()
                .sections
                .unwrap();
                let mut outputs = [output(b".text", 0x500000, 6), output(b".bss", 0x300000, 3)];
                if nobits {
                    outputs[1].sh_type = 8;
                } else {
                    outputs[1].addr = 0x600000;
                    outputs[1].lma = Lma::new(0x600000);
                }
                let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
                let headers = 288;
                let laid = layout(
                    &mut outputs,
                    &order,
                    headers,
                    0x400000,
                    SegmentPolicy {
                        anchors: &[],
                        header_reserve: (0, 0),
                        physical: &[],
                        headerless: false,
                        page: 4096,
                        rules: SegmentRules {
                            separate_code: rosegment,
                            lld: LldSegments::when(lld, rosegment, None),
                            paging: Paging::Demand,
                        },
                        load_headers: true,
                        script: &script,
                        regions: &[],
                        assigned_regions: &[],
                        relro_padding: None,
                        kept_empty: None,
                    },
                )
                .unwrap();
                let mapped = laid
                    .segments
                    .iter()
                    .find(|s| s.offset == 0 && s.filesz >= headers)
                    .unwrap_or_else(|| panic!("headers unmapped: lld={lld} rosegment={rosegment} nobits={nobits}"));
                assert!(mapped.memsz >= headers);
                assert_eq!(mapped.vaddr, if nobits { 0x2ff000 } else { 0x4ff000 });
            }
        }
    }
}

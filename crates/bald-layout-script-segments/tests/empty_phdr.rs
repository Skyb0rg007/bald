use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{Arch, PT_LOAD, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{LldSegments, Paging, SegmentRules};
use bald_layout_script_phdr::{DeclaredPhdrInputs, declared_phdrs};
use bald_layout_script_segments::{SegmentPolicy, layout};
use bald_layout_script_state::ScriptSymbols;

#[test]
fn retained_empty_phdr_members_share_their_loads_file_mapping() {
    for lld in [false, true] {
        for prefix in ["", "FILEHDR", "PHDRS", "FILEHDR PHDRS"] {
            for kind in [SHT_PROGBITS, SHT_NOBITS] {
                for gap in [0, 4096, 0x400000] {
                    for tail_gap in [0, 4096] {
                        check(lld, prefix, kind, gap, tail_gap);
                    }
                }
            }
        }
    }
}

fn check(lld: bool, prefix: &str, kind: u32, gap: u64, tail_gap: u64) {
    let script = bald_script_parse::parse_linking_for(
        &format!(
            "PHDRS {{ text PT_LOAD {prefix} FLAGS(5); }} SECTIONS {{
             .vectors : {{ KEEP(*(.vectors)) }} :text
             .text : {{ *(.text) }} :text
             .tail : {{ KEEP(*(.tail)) }} :text }}"
        ),
        None,
        false,
        lld,
    )
    .unwrap()
    .sections
    .unwrap();
    let headers = 120;
    let start = 0x400000 + if prefix.is_empty() { 0 } else { headers };
    let mut outputs: Vec<_> = [
        (b".vectors".as_slice(), start, 0, kind, 3),
        (b".text".as_slice(), start + gap, 4, SHT_PROGBITS, 6),
        (b".tail".as_slice(), start + gap + 4 + tail_gap, 0, kind, 3),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (name, addr, size, sh_type, flags))| OutputSection {
        mbind_node: 0,
        name: name.to_vec().into_boxed_slice(),
        flags,
        sh_type,
        script_command: std::num::NonZeroU32::new(i as u32 + 1),
        align: 1,
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    })
    .collect();
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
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
                separate_code: false,
                lld: LldSegments::when(lld, true, None),
                paging: Paging::Demand,
            },
            load_headers: !prefix.is_empty(),
            script: &script,
            regions: &[],
            assigned_regions: &[],
            relro_padding: None,
            kept_empty: None,
        },
    )
    .unwrap();
    let (phdrs, _) = declared_phdrs(&DeclaredPhdrInputs {
        anchors: &[],
        sections: &script,
        output_sections: &outputs,
        order: &order,
        load_segments: &laid.segments,
        symbols: ScriptSymbols { values: &Default::default(), sections: &Default::default() },
        object_symbols: &Default::default(),
        headers_size: headers,
        page_size: 4096,
        arch: Arch::X86_64,
        lld,
        relro: None,
    })
    .unwrap();
    let load = phdrs.iter().find(|header| header.p_type == PT_LOAD).unwrap();
    let text = &outputs[1];
    assert!(load.p_filesz <= load.p_memsz, "lld={lld} {prefix} kind={kind} gap={gap} tail_gap={tail_gap}");
    assert_eq!(load.p_offset % load.p_align, load.p_vaddr % load.p_align);
    assert_eq!(text.offset.get(), load.p_offset + text.addr - load.p_vaddr);
    assert!(text.offset.get() + text.size <= load.p_offset + load.p_filesz);
    if lld {
        let expected = if prefix.is_empty() { 4096 } else { headers };
        assert_eq!(outputs[0].offset.get(), expected);
        assert_eq!(text.offset.get(), expected + gap);
    }
}

#[test]
fn removed_empty_loads_do_not_align_file_placement() {
    for tag in ["a", "NONE", "b"] {
        let script = bald_script_parse::parse_linking_for(
            &format!(
                "PHDRS {{ a PT_LOAD; b PT_LOAD; }} SECTIONS {{
                 .vectors 0x400200 : {{ KEEP(*(.vectors)) }} :{tag}
                 .text 0x401100 : {{ *(.text) }} :b }}"
            ),
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs: Vec<_> = [(b".vectors".as_slice(), 0x400200, 0), (b".text".as_slice(), 0x401100, 4)]
            .into_iter()
            .enumerate()
            .map(|(i, (name, addr, size))| OutputSection {
                mbind_node: 0,
                name: name.to_vec().into_boxed_slice(),
                flags: 6,
                sh_type: SHT_PROGBITS,
                script_command: std::num::NonZeroU32::new(i as u32 + 1),
                align: 1,
                size,
                entsize: 0,
                addr,
                lma: Lma::new(addr),
                offset: FileOffset::new(0),
                rank: 0,
                inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                script_name_primary: true,
                backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
            })
            .collect();
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
        layout(
            &mut outputs,
            &order,
            176,
            0x400000,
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
                load_headers: false,
                script: &script,
                regions: &[],
                assigned_regions: &[],
                relro_padding: None,
                kept_empty: None,
            },
        )
        .unwrap();
        let expected = if tag == "b" { [0x200, 0x1100] } else { [176, 0x100] };
        assert_eq!([outputs[0].offset.get(), outputs[1].offset.get()], expected, "{tag}");
    }
}

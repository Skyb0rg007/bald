use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::LinkerMade;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn empty_backend_after_overlay_keeps_aligned_history_for_overlapping_data() {
    // GNU ld oracle: data ending at/before the aligned empty anchor resets
    // its LMA; overlapping it retains the normally aligned overlay history.
    for (data_size, expected) in [(1, 0x20005), (3, 0x20005), (4, 0x110d), (8, 0x110d), (16, 0x110d)] {
        let script = bald_script_parse::parse_linking_for(
                "SECTIONS { . = 0x1000; .text : { *(.text) } OVERLAY 0x20000 : AT(0x1100) { .o1 { *(.ov1) } .o2 { *(.ov2) } } .data : { *(.data) } }",
                None, false, false).unwrap().sections.unwrap();
        let mut outputs: Vec<_> = [
            (b".text".as_slice(), 1, 6, 1, 1),
            (b".o1", 3, 6, 1, 1),
            (b".o2", 5, 6, 1, 1),
            (b".rela.dyn", 0, 2, 4, 8),
            (b".data", data_size, 3, 1, 1),
            (b".got", 0, 3, 1, 8),
        ]
        .into_iter()
        .map(|(name, size, flags, sh_type, align)| {
            let command = script
                .commands()
                .iter()
                .position(|command| matches!(command, Command::Output(output) if output.name.as_bytes() == name));
            OutputSection {
                mbind_node: 0,
                name: name.into(),
                flags,
                sh_type,
                script_command: command.and_then(|at| NonZeroU32::new(at as u32 + 1)),
                align,
                size,
                entsize: 0,
                addr: 0,
                lma: Lma::new(0),
                offset: FileOffset::new(0),
                rank: 0,
                inputs: HostedInputs::ORDINARY,
                script_name_primary: true,
                backend_metadata: if command.is_none() {
                    BackendMetadata::generated(align, true)
                } else {
                    BackendMetadata::NONE
                },
                script_input_policy: ScriptInputPolicy::NONE,
            }
        })
        .collect();
        let generated = [
            LinkerMade {
                sh_type: 4,
                name: b".rela.dyn",
                id: Some(OutputSectionId::from_u32(3)),
                size: 0,
                align: 8,
                flags: 2,
            },
            LinkerMade {
                sh_type: 1,
                name: b".got",
                id: Some(OutputSectionId::from_u32(5)),
                size: 0,
                align: 8,
                flags: 3,
            },
        ];
        let order: Vec<_> = (0..6).map(OutputSectionId::from_u32).collect();
        bald_layout_script_walk::one_pass(
            &mut outputs,
            &mut [],
            &PassInputs {
                empty_retention: Default::default(),
                reserved_loads: 0,
                reuse: None,
                layout: ScriptLayoutInputs {
                    by_command: &[],
                    early_defined: None,
                    sections: &script,
                    order: &order,
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &Default::default(),
                    base: 0,
                    page: 4096,
                    segments: bald_layout_placement::SegmentRules::gnu(false),
                    headerless: false,
                    load_headers: false,
                    always_made: &[(b".rela.dyn", 2), (b".got", 3)],
                },
                plans: &[],
                anchors: &[1, 2, 3, 3, 4, 4],
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 64,
                assign_addresses: true,
                relocatable: false,
                lld: false,
                injected_tails: &[],
                linker_made: &generated,
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        assert_eq!(outputs[4].addr, 0x20005);
        assert_eq!(outputs[4].lma.get(), expected, "data size {data_size}");
    }
}

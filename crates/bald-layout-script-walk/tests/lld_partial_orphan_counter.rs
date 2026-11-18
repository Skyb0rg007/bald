use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn lld_partial_orphans_do_not_replace_the_script_location_counter() {
    for (lld, partial, expected) in [(true, true, 0x1000), (true, false, 0x1003), (false, true, 3)] {
        let script = bald_script_parse::parse_linking_for(
            "SECTIONS { . = 0x1000; .text : { *(.text) } . = 0; marker = .; .after : { BYTE(0x42) } }",
            None,
            false,
            lld,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs: Vec<_> =
            [(b".orphan".as_slice(), 3, 2), (b".text".as_slice(), 4, 6), (b".after".as_slice(), 1, 2)]
                .into_iter()
                .map(|(name, size, flags)| {
                    let command = script
                        .commands()
                        .iter()
                        .position(|command| matches!(command, Command::Output(section) if section.name == name));
                    OutputSection {
                        mbind_node: 0,
                        name: name.to_vec().into_boxed_slice(),
                        flags,
                        sh_type: 1,
                        script_command: command.and_then(|index| NonZeroU32::new(index as u32 + 1)),
                        align: 1,
                        size,
                        entsize: 0,
                        addr: 0,
                        lma: Lma::new(0),
                        offset: FileOffset::new(0),
                        rank: 0,
                        inputs: if name == b".after" {
                            bald_output_section_bits::HostedInputs::NONE
                        } else {
                            bald_output_section_bits::HostedInputs::MERGED
                        },
                        script_name_primary: true,
                        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                    }
                })
                .collect();
        let mut order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
        let anchors = if lld && partial {
            bald_layout_script_order::relocatable_order(&script, &outputs, &mut order)
        } else {
            vec![0, 1, 4]
        };
        bald_layout_script_walk::one_pass(
            &mut outputs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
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
                    segments: bald_layout_placement::SegmentRules {
                        separate_code: false,
                        lld: bald_layout_placement::LldSegments::when(true, true, None),
                        paging: bald_layout_placement::Paging::Demand,
                    },
                    headerless: true,
                    load_headers: false,
                    always_made: &[],
                },
                plans: &[],
                anchors: &anchors,
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 64,
                assign_addresses: true,
                relocatable: partial,
                lld,
                injected_tails: &[],
                linker_made: &[],
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        assert_eq!(outputs[1].addr, expected, "lld={lld}, partial={partial}");
        assert_eq!(outputs[1].lma, Lma::new(expected));
    }
}

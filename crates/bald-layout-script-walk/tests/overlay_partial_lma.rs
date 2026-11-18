use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn partial_overlay_load_addresses_follow_each_frontend_phase() {
    for (lld, relocatable, headerless) in
        [(false, false, false), (false, false, true), (false, true, true), (true, true, true)]
    {
        let sections = bald_script_parse::parse_linking_for(
            "SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one { *(.ov1) } .two { *(.ov2) } } }",
            None,
            false,
            lld,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs: Vec<_> = [(b".one".as_slice(), 3), (b".two".as_slice(), 2)]
            .into_iter()
            .map(|(name, size)| {
                let command = sections
                    .commands()
                    .iter()
                    .position(|command| matches!(command, Command::Output(section) if section.name == name))
                    .unwrap();
                OutputSection {
                    mbind_node: 0,
                    name: name.to_vec().into_boxed_slice(),
                    flags: 2,
                    sh_type: 1,
                    script_command: NonZeroU32::new(command as u32 + 1),
                    align: 1,
                    size,
                    entsize: 0,
                    addr: 0,
                    lma: Lma::new(0),
                    offset: FileOffset::new(0),
                    rank: 0,
                    inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                    script_name_primary: true,
                    backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                    script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                }
            })
            .collect();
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
                    sections: &sections,
                    order: &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &Default::default(),
                    base: 0x400000,
                    page: 4096,
                    segments: bald_layout_placement::SegmentRules::gnu(false),
                    headerless,
                    load_headers: false,
                    always_made: &[],
                },
                plans: &[],
                anchors: &[0, 0],
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 64,
                assign_addresses: true,
                relocatable,
                lld,
                injected_tails: &[],
                linker_made: &[],
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        assert_eq!(outputs[0].lma, Lma::new(if relocatable && lld { 0x500000 } else { 0x800000 }));
        assert_eq!(
            outputs[1].lma,
            Lma::new(if relocatable { 0x500000 } else { 0x800003 }),
            "lld={lld}, relocatable={relocatable}, headerless={headerless}"
        );
    }
}

use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::LinkerMade;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn empty_backend_history_preserves_the_dot_but_updates_the_prior_load_position() {
    for memory in [false, true] {
        for fixed in ["", "0x4000"] {
            let prefix = if memory { "MEMORY { R : ORIGIN = 0x1000, LENGTH = 0x10000 }" } else { "" };
            let region = if memory { ">R" } else { "" };
            let script = bald_script_parse::parse_linking_for(&format!(
                "{prefix} SECTIONS {{ .text 0x1000 : AT(0x2000) {{ *(.text) }} {region} .data {fixed} : {{ *(.data) }} {region} .tail : {{ *(.tail) }} {region} }}"
            ), None, false, false).unwrap().sections.unwrap();
            let mut outputs: Vec<_> = [
                (b".text".as_slice(), 12, 6, 1, 1),
                (b".rela.dyn", 0, 2, 4, 8),
                (b".data", 1, 3, 1, 1),
                (b".got", 0, 3, 1, 8),
                (b".tail", 1, 3, 1, 1),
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
                    id: Some(OutputSectionId::from_u32(1)),
                    size: 0,
                    align: 8,
                    flags: 2,
                },
                LinkerMade {
                    sh_type: 1,
                    name: b".got",
                    id: Some(OutputSectionId::from_u32(3)),
                    size: 0,
                    align: 8,
                    flags: 3,
                },
            ];
            let order: Vec<_> = (0..5).map(OutputSectionId::from_u32).collect();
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
                    anchors: &[0, 0, 1, 1, 2],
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
            let address = if fixed.is_empty() { 0x100c } else { 0x4000 };
            assert_eq!(outputs[2].addr, address);
            // A fixed VMA inherits GNU's prior delta; the empty backend
            // following this section resets the tail's load position.
            assert_eq!(outputs[2].lma.get(), address + if fixed.is_empty() { 0 } else { 0x1000 });
            assert_eq!(outputs[4].addr, address + 1);
            assert_eq!(outputs[4].lma.get(), address + 1);
        }
    }
}

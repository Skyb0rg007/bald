use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::LinkerMade;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn absent_backend_keeps_previous_owner_but_real_empty_and_retained_outputs_own_dot() {
    for (body, ordinary, referenced, owner) in [
        ("*(.got.plt)", false, false, 0),
        ("KEEP(*(.got.plt))", false, false, 0),
        ("*(.got.plt)", true, false, 1),
        ("marker = .;", false, false, 1),
        ("*(.got.plt)", false, true, 1),
    ] {
        let query = if referenced { "probe = ADDR(.gap);" } else { "" };
        let script = bald_script_parse::parse_linking_for(
            &format!("SECTIONS {{ .text 0x10000 : {{ *(.text) }} .gap : {{ {body} }} . = ALIGN(0x1000); after = .; {query} .tail : {{ *(.tail) }} }}"),
            None, false, true,
        ).unwrap().sections.unwrap();
        let mut outputs: Vec<_> = [(b".text".as_slice(), 16, 6), (b".gap", 0, 3), (b".tail", 4, 2)]
            .into_iter()
            .enumerate()
            .map(|(index, (name, size, flags))| {
                let command = script
                    .commands()
                    .iter()
                    .position(|command| {
                        matches!(command,
                    Command::Output(output) if output.name.as_bytes() == name)
                    })
                    .unwrap();
                OutputSection {
                    mbind_node: 0,
                    name: name.into(),
                    flags,
                    sh_type: 1,
                    script_command: NonZeroU32::new(command as u32 + 1),
                    align: 1,
                    size,
                    entsize: 0,
                    addr: 0,
                    lma: Lma::new(0),
                    offset: FileOffset::new(0),
                    rank: 0,
                    inputs: if index != 1 || ordinary { HostedInputs::ORDINARY } else { HostedInputs::NONE },
                    script_name_primary: true,
                    backend_metadata: if index == 1 {
                        BackendMetadata::generated(8, true)
                    } else {
                        BackendMetadata::NONE
                    },
                    script_input_policy: ScriptInputPolicy::NONE,
                }
            })
            .collect();
        let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
        let anchors: Vec<_> =
            outputs.iter().map(|output| i64::from(output.script_command.unwrap().get() - 1)).collect();
        let generated = [LinkerMade { sh_type: 1, name: b".got.plt", id: Some(order[1]), size: 0, align: 8, flags: 3 }];
        let (pass, _) = bald_layout_script_walk::one_pass(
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
                    always_made: &[(b".got.plt", 3)],
                },
                plans: &[],
                anchors: &anchors,
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 0,
                assign_addresses: true,
                relocatable: false,
                lld: true,
                injected_tails: &[],
                linker_made: &generated,
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        assert_eq!(pass.symbols[b"after".as_slice()], 0x11000);
        assert_eq!(
            pass.symbol_sections[b"after".as_slice()],
            SymbolSection::BodyDot(SectionRef::Output(owner)),
            "body={body} ordinary={ordinary} referenced={referenced}"
        );
    }
}

use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_sections::Command;
use std::num::NonZeroU32;

// LLD's ByteCommand evaluates expressions after assignAddresses, whereas an
// outside assignment reads the live dot before the following orphan events.
#[test]
fn memory_cursor_retains_the_final_raw_walk_including_empty_orphan_resets() {
    for partial in [false, true] {
        for (orphans, info, tls) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let text = format!(
                "MEMORY {{ FLASH : ORIGIN = ALIGN(4096), LENGTH = ALIGN(16) + 64 RAM : ORIGIN = 0x400000, LENGTH = 0x1000000 }} SECTIONS {{ .text 0x400000 : {{ *(.text) }} >RAM .query 0x401000 : {{ QUAD(ORIGIN(FLASH)); }} >RAM . = 0x509123; {} }} late_origin = ORIGIN(FLASH);",
                if info {
                    ".note 0x880123 (INFO) : { note_start = ABSOLUTE(.); BYTE(7) }"
                } else if tls {
                    ".tbss 0x880123 : { *(.tbss) } >RAM"
                } else {
                    ""
                }
            );
            let script = bald_script_parse::parse_linking_for(&text, None, false, true)
                .unwrap()
                .sections
                .unwrap();
            let names: &[(&[u8], u64, u64)] = if orphans {
                &[
                    (b".text", 12, 6),
                    (b".query", 8, 2),
                    (b".data", 0, 3),
                    (b".bss", 0, 3),
                ]
            } else if info {
                &[(b".text", 12, 6), (b".query", 8, 2), (b".note", 1, 0)]
            } else if tls {
                &[(b".text", 12, 6), (b".query", 8, 2), (b".tbss", 1, 0x403)]
            } else {
                &[(b".text", 12, 6), (b".query", 8, 2)]
            };
            let mut outputs: Vec<_> = names
                .iter()
                .map(|&(name, size, flags)| {
                    let command = script.commands().iter().position(
                    |command| matches!(command, Command::Output(section) if section.name == name),
                );
                    OutputSection {
                        mbind_node: 0,
                        name: name.to_vec().into_boxed_slice(),
                        flags,
                        sh_type: if name == b".tbss" { 8 } else { 1 },
                        script_command: command.and_then(|n| NonZeroU32::new(n as u32 + 1)),
                        align: 1,
                        size,
                        entsize: 0,
                        addr: 0,
                        lma: Lma::new(0),
                        offset: FileOffset::new(0),
                        rank: 0,
                        inputs: if name == b".note" {
                            bald_output_section_bits::HostedInputs::NONE
                        } else {
                            bald_output_section_bits::HostedInputs::ORDINARY
                        },
                        script_name_primary: true,
                        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                    }
                })
                .collect();
            let order: Vec<_> = (0..outputs.len())
                .map(|n| OutputSectionId::from_u32(n as u32))
                .collect();
            let anchors: Vec<_> = outputs
                .iter()
                .map(|output| {
                    output
                        .script_index()
                        .map_or(script.commands().len() as i64 - 1, |n| n as i64)
                })
                .collect();
            let dots = script
                .effective_assignments()
                .filter(|assignment| assignment.name == "note_start")
                .map(|assignment| (assignment.id, 0))
                .collect();
            let (result, _) = bald_layout_script_walk::one_pass(
                &mut outputs,
                &mut [],
                &PassInputs {
                    reserved_loads: 0,
                    empty_retention: Default::default(),
                    reuse: None,
                    layout: ScriptLayoutInputs {
                        early_defined: None,
                        sections: &script,
                        order: &order,
                        script_dots: &[],
                        object_symbols: &Default::default(),
                        provided_symbols: &Default::default(),
                        base: 0,
                        page: 4096,
                        segments: bald_layout_placement::SegmentRules::gnu(false),
                        headerless: true,
                        load_headers: false,
                        always_made: &[],
                    },
                    plans: &[],
                    anchors: &anchors,
                    dots: &dots,
                    previous_sections: &Default::default(),
                    previous_relro_len: None,
                    previous_symbols: None,
                    headers_size: 64,
                    assign_addresses: true,
                    relocatable: partial,
                    lld: true,
                    injected_tails: &[],
                    linker_made: &[],
                },
                bald_elf_types::Arch::X86_64,
            )
            .unwrap();
            let expected = if orphans && !partial {
                0x401008
            } else {
                0x509123
            };
            assert_eq!(
                result.replayed.empty.memory_cursor,
                Some(expected),
                "partial={partial}, orphans={orphans}, info={info}, tls={tls}"
            );
            assert_eq!(result.symbols[b"late_origin".as_slice()], 0x50a000);
            if info {
                assert_eq!(outputs[2].addr, 0);
                assert_eq!(result.symbols[b"note_start".as_slice()], 0);
            }
        }
    }
}

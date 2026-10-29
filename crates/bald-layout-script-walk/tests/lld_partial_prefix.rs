use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn preplacement_dot_values_are_offsets_and_later_reads_follow_the_owner() {
    for (initial, memory) in [(0, false), (0x1000, false), (0, true), (0x1000, true)] {
        let (regions, placement) = if memory {
            // The raw script addresses remain observable even when MEMORY is
            // ignored for -r. A final link cannot fit .text in this region.
            (
                "MEMORY { ROM (rx) : ORIGIN = 0x8000, LENGTH = 1 }",
                ">ROM AT>ROM",
            )
        } else {
            ("", "")
        };
        let text = format!(
            "{regions} SECTIONS {{ . = {initial}; before = DEFINED(marker); marker = .; alias = marker; PROVIDE(provided = marker); HIDDEN(hidden = marker); absolute = ABSOLUTE(.); prefix_shifted = ABSOLUTE(.) - 4; seen = DEFINED(marker); .text 0x400000 : {{ *(.text) }} {placement} later = marker; absolute_later = ABSOLUTE(marker); shifted = marker + 4; forced_shifted = ABSOLUTE(marker) - 4; direct_shifted = ABSOLUTE(.) - 4; }}"
        );
        let script = bald_script_parse::parse_linking_for(&text, None, false, true)
            .unwrap()
            .sections
            .unwrap();
        let command = script
            .commands()
            .iter()
            .position(|c| matches!(c, Command::Output(_)))
            .unwrap();
        let mut outputs = vec![OutputSection {
            mbind_node: 0,
            name: b".text".to_vec().into_boxed_slice(),
            flags: 6,
            sh_type: 1,
            script_command: NonZeroU32::new(command as u32 + 1),
            align: 1,
            size: 4,
            entsize: 0,
            addr: 0,
            lma: Lma::new(0),
            offset: FileOffset::new(0),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::MERGED,
            script_name_primary: true,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        }];
        let provided = script
            .effective_assignments()
            .filter(|a| a.provide)
            .map(|a| a.id)
            .collect();
        let (pass, _) = bald_layout_script_walk::one_pass(
            &mut outputs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse: None,
                layout: ScriptLayoutInputs {
                    early_defined: None,
                    sections: &script,
                    order: &[OutputSectionId::from_u32(0)],
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &provided,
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
                anchors: &[command as i64],
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 64,
                assign_addresses: true,
                relocatable: true,
                lld: true,
                injected_tails: &[],
                linker_made: &[],
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        for name in [b"marker".as_slice(), b"alias", b"provided", b"hidden"] {
            assert_eq!(pass.symbols[name], initial);
            assert_eq!(
                pass.symbol_sections[name],
                SymbolSection::DotIn(SectionRef::Output(0))
            );
        }
        assert_eq!(pass.symbols[b"later".as_slice()], initial);
        assert_eq!(
            pass.symbol_sections[b"later".as_slice()],
            SymbolSection::DotIn(SectionRef::Output(0))
        );
        assert_eq!(
            pass.symbols[b"prefix_shifted".as_slice()],
            initial.wrapping_sub(4)
        );
        assert_eq!(
            pass.symbol_sections[b"prefix_shifted".as_slice()],
            SymbolSection::DotIn(SectionRef::Output(0))
        );
        assert_eq!(pass.symbols[b"shifted".as_slice()], initial + 4);
        assert_eq!(
            pass.symbol_sections[b"shifted".as_slice()],
            SymbolSection::DotIn(SectionRef::Output(0))
        );
        assert_eq!(
            pass.symbols[b"forced_shifted".as_slice()],
            initial.wrapping_sub(4)
        );
        assert_eq!(
            pass.symbol_sections[b"forced_shifted".as_slice()],
            SymbolSection::DotIn(SectionRef::Output(0))
        );
        assert_eq!(pass.symbols[b"direct_shifted".as_slice()], 0x400000);
        assert_eq!(
            pass.symbol_sections[b"direct_shifted".as_slice()],
            SymbolSection::Section(SectionRef::Output(0))
        );
        assert_eq!(pass.symbols[b"absolute_later".as_slice()], initial);
        assert_eq!(
            pass.symbol_sections[b"absolute_later".as_slice()],
            SymbolSection::Absolute
        );
        assert_eq!(pass.symbols[b"absolute".as_slice()], initial);
        assert_eq!(
            pass.symbol_sections[b"absolute".as_slice()],
            SymbolSection::Absolute
        );
        assert_eq!(pass.symbols[b"before".as_slice()], 0);
        assert_eq!(pass.symbols[b"seen".as_slice()], 1);
    }
}

use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn lld_restores_nonalloc_dot_without_restoring_the_current_output_owner() {
    for partial in [false, true] {
        for address in ["", "0x880123"] {
            let text = format!(
                "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .query 0x401000 : {{ BYTE(1); }} .info {address} (INFO) : {{ inside = .; inside_abs = ABSOLUTE(.); BYTE(7); inside_end = .; }} after = .; alias = after; PROVIDE(provided = after); HIDDEN(hidden = after); absolute = ABSOLUTE(.); .tail 0x402000 : {{ BYTE(7); }} tail_end = .; }}"
            );
            let script = bald_script_parse::parse_linking_for(&text, None, false, true)
                .unwrap()
                .sections
                .unwrap();
            let mut outputs: Vec<_> = [
                (b".text".as_slice(), 12, 6),
                (b".query", 48, 2),
                (b".info", 1, 0),
                (b".tail", 1, 2),
            ]
            .into_iter()
            .map(|(name, size, flags)| {
                let command = script
                    .commands()
                    .iter()
                    .position(|c| matches!(c, Command::Output(o) if o.name.as_bytes() == name))
                    .unwrap();
                OutputSection {
                    mbind_node: 0,
                    name: name.to_vec().into_boxed_slice(),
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
                    inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                    script_name_primary: true,
                    backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                    script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                }
            })
            .collect();
            let order: Vec<_> = (0..4).map(OutputSectionId::from_u32).collect();
            let anchors: Vec<_> = outputs
                .iter()
                .map(|o| i64::from(o.script_command.unwrap().get() - 1))
                .collect();
            let dots = script
                .effective_assignments()
                .filter(|a| a.name.as_bytes().starts_with(b"inside"))
                .map(|a| (a.id, u64::from(a.name == "inside_end")))
                .collect();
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
                        order: &order,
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
            for name in [b"after".as_slice(), b"alias", b"provided", b"hidden"] {
                assert_eq!(pass.symbols[name], 0x401030);
                assert_eq!(
                    pass.symbol_sections[name],
                    SymbolSection::BodyDot(SectionRef::Output(2)),
                    "{}",
                    String::from_utf8_lossy(name)
                );
            }
            assert_eq!(outputs[2].addr, 0);
            assert_eq!(pass.symbols[b"inside".as_slice()], 0);
            assert_eq!(pass.symbols[b"inside_end".as_slice()], 1);
            assert_eq!(pass.symbols[b"inside_abs".as_slice()], 0);
            assert_eq!(
                pass.symbol_sections[b"inside_abs".as_slice()],
                SymbolSection::Absolute
            );
            assert_eq!(pass.symbols[b"absolute".as_slice()], 0x401030);
            assert_eq!(
                pass.symbol_sections[b"absolute".as_slice()],
                SymbolSection::Absolute
            );
            assert_eq!(pass.symbols[b"tail_end".as_slice()], 0x402001);
            assert_eq!(
                pass.symbol_sections[b"tail_end".as_slice()],
                SymbolSection::BodyDot(SectionRef::Output(3))
            );
        }
    }
}

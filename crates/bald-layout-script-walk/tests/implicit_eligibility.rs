use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_parse::parse_linking_for;
use std::num::NonZeroU32;

#[test]
fn fixed_vma_keeps_frontend_memory_eligibility_and_explicit_region_controls() {
    for lld in [false, true] {
        for attributes in ["", "()", "(!)", "(!!)", "(a)"] {
            for fixed in [false, true] {
                for explicit in [false, true] {
                    let expected = match attributes {
                        "()" => false,
                        "(!)" | "(!!)" => lld && explicit,
                        "(a)" => true,
                        _ => explicit || fixed && !lld,
                    };
                    let text = format!(
                        "MEMORY {{ RAM {attributes} : ORIGIN = 0x400000, LENGTH = 0x10000 }} SECTIONS {{ .text {}: {{ *(.text) }} {} }}",
                        if fixed { "0x400000 " } else { "" },
                        if explicit { ">RAM" } else { "" },
                    );
                    let context = format!("lld={lld}, {attributes}, fixed={fixed}, explicit={explicit}");
                    let Ok(parsed) = parse_linking_for(&text, None, false, lld) else {
                        assert!(!expected, "{context}");
                        continue;
                    };
                    let sections = parsed.sections.unwrap();
                    let mut outputs = [OutputSection {
                        mbind_node: 0,
                        name: b".text".to_vec().into_boxed_slice(),
                        flags: 6,
                        sh_type: 1,
                        script_command: NonZeroU32::new(1),
                        align: 1,
                        size: 12,
                        entsize: 0,
                        addr: 0,
                        lma: Lma::new(0),
                        offset: FileOffset::new(0),
                        rank: 0,
                        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                        script_name_primary: true,
                        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                    }];
                    let result = bald_layout_script_walk::one_pass(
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
                                order: &[OutputSectionId::from_u32(0)],
                                script_dots: &[],
                                object_symbols: &Default::default(),
                                provided_symbols: &Default::default(),
                                base: 0x400000,
                                page: 4096,
                                segments: bald_layout_placement::SegmentRules::gnu(false),
                                headerless: false,
                                load_headers: false,
                                always_made: &[],
                            },
                            plans: &[],
                            anchors: &[0],
                            dots: &Default::default(),
                            previous_sections: &Default::default(),
                            previous_relro_len: None,
                            previous_symbols: None,
                            headers_size: 64,
                            assign_addresses: true,
                            relocatable: false,
                            lld,
                            injected_tails: &[],
                            linker_made: &[],
                        },
                        bald_elf_types::Arch::X86_64,
                    );
                    assert_eq!(
                        result.is_ok(),
                        expected,
                        "{context}: {}",
                        result.err().map_or_else(String::new, |e| e.to_string())
                    );
                    if expected {
                        assert_eq!(outputs[0].addr, 0x400000);
                    }
                }
            }
        }
    }
}

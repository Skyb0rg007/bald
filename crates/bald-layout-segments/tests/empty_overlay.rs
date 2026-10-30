use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::drop_empty_sections;
use bald_script_sections::{Command, Sections};

#[test]
fn lld_retains_only_the_empty_overlay_lead_header_while_gnu_and_ordinary_empty_sections_drop() {
    for lld in [false, true] {
        for (overlay, overlay_lead) in [(None, false), (Some(1), false), (Some(1), true)] {
            let script = Sections::from_parsed(
                vec![Command::Output(Box::new(
                    bald_script_sections::OutputSection {
                        name: ".one".into(),
                        overlay,
                        overlay_lead,
                        ..Default::default()
                    },
                ))],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
            );
            let output = OutputSection {
                mbind_node: 0,
                name: b".one".to_vec().into_boxed_slice(),
                flags: SHF_ALLOC,
                sh_type: SHT_PROGBITS,
                script_command: std::num::NonZeroU32::new(1),
                align: 1,
                size: 0,
                entsize: 0,
                addr: 0x500000,
                lma: Lma::new(0x500000),
                offset: FileOffset::new(0x1000),
                rank: 0,
                inputs: bald_output_section_bits::HostedInputs::NONE,
                script_name_primary: true,
                backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
            };
            let id = OutputSectionId::from_u32(0);
            let mut order = vec![id];
            drop_empty_sections(
                &[output],
                &mut order,
                Some(&script),
                &[false],
                lld,
                |_| false,
                || (vec![false], vec![false]),
            );
            assert_eq!(
                order,
                if lld && overlay_lead {
                    vec![id]
                } else {
                    vec![]
                }
            );
        }
    }
}

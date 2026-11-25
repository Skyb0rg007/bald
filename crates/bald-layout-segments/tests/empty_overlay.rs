use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::drop_empty_sections;
use bald_script_sections::{Command, Sections};

#[test]
fn lld_retains_only_the_empty_overlay_lead_header_while_gnu_and_ordinary_empty_sections_drop() {
    for lld in [false, true] {
        for (overlay, overlay_lead) in [(None, false), (Some(1), false), (Some(1), true)] {
            let script = Sections::from_parsed(
                vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                    name: ".one".into(),
                    overlay,
                    overlay_lead,
                    ..Default::default()
                }))],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
            );
            let output = OutputSection {
                script_command: std::num::NonZeroU32::new(1),
                offset: FileOffset::new(0x1000),
                inputs: bald_output_section_bits::HostedInputs::NONE,
                ..bald_test_support_output_section::section(b".one", SHF_ALLOC, SHT_PROGBITS, 0, 1, 0x500000)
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
            assert_eq!(order, if lld && overlay_lead { vec![id] } else { vec![] });
        }
    }
}

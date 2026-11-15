use bald_elf_types::{SHF_ALLOC, SHT_NOTE, SHT_PROGBITS};
use bald_input_types::InputSectionId;
use bald_layout_script_types::{LinkerMade, OutSecs, ScriptItem, ScriptSecPlan};
use bald_script_sections::{Command, OutputSection, Sections};

#[test]
fn metadata_preparation_preserves_lld_regular_hosts_before_note_header_counting() {
    for (lld, expected) in [(false, SHT_NOTE), (true, SHT_PROGBITS)] {
        let mut script = Sections::from_parsed(
            vec![Command::Output(Box::new(OutputSection { name: ".rodata".into(), ..Default::default() }))],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        script.lld = lld;
        let mut sections = OutSecs::default();
        let host = sections.get_script_sec(b".rodata", SHF_ALLOC, SHT_PROGBITS, 0);
        sections.secs[host].inputs.add_ordinary();
        sections.secs[host].remember_script_input_type(Some(SHT_PROGBITS));
        let plans = [ScriptSecPlan {
            input_policy: 16 | u8::from(lld) << 7,
            memory_eligible: true,
            zero_contents: false,
            address_sensitive: true,
            out_sec: host,
            subalign: None,
            order_groups: Vec::new(),
            items: vec![
                ScriptItem::Synthetic { name: b".note.gnu.build-id" },
                ScriptItem::Input {
                    section: InputSectionId::from_usize_unchecked(0, 1),
                    align: 1,
                    advance: 1,
                    zero: false,
                    scripted: true,
                },
            ],
        }];
        let made = [LinkerMade {
            name: b".note.gnu.build-id",
            id: None,
            sh_type: SHT_NOTE,
            flags: SHF_ALLOC,
            size: 36,
            align: 4,
        }];
        bald_layout_script_pass::prepare_note_types(Some(&script), &plans, &mut sections.secs, &made, false);
        assert_eq!(sections.secs[host].sh_type, expected, "personality lld={lld}");
        assert_eq!(sections.secs[host].script_input_type(), Some(expected), "personality lld={lld}");
    }
}

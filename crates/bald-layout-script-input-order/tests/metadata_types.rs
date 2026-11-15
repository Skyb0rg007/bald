use bald_elf_types::{SHF_ALLOC, SHT_NOTE, SHT_PROGBITS};
use bald_layout_script_types::{LinkerMade, OutSecs, ScriptItem, ScriptSecPlan};

#[test]
fn leading_generated_notes_preserve_the_personalitys_regular_host_contract() {
    let made =
        [LinkerMade { name: b".note.gnu.build-id", id: None, sh_type: SHT_NOTE, flags: SHF_ALLOC, size: 36, align: 4 }];
    for (policy, expected) in [(128 | 16, SHT_PROGBITS), (128 | 16 | 64, SHT_PROGBITS), (16 | 64, SHT_NOTE)] {
        let mut sections = OutSecs::default();
        let host = sections.add_unique(b".rodata", SHF_ALLOC, SHT_PROGBITS);
        sections.secs[host].inputs.add_ordinary();
        sections.secs[host].remember_script_input_type(Some(SHT_PROGBITS));
        let mut plans = [ScriptSecPlan {
            input_policy: policy,
            memory_eligible: true,
            zero_contents: false,
            address_sensitive: true,
            out_sec: host,
            subalign: None,
            order_groups: Vec::new(),
            items: vec![
                ScriptItem::Synthetic { name: b".note.gnu.build-id" },
                ScriptItem::Merged { block: 0, align: 1, size: 1, scripted: true },
            ],
        }];
        bald_layout_script_input_order::order(&mut plans, &[], &made, &mut sections.secs).unwrap();
        assert_eq!(sections.secs[host].sh_type, expected, "policy {policy}");
        assert_eq!(sections.secs[host].script_input_type(), Some(expected), "policy {policy}");
    }
}

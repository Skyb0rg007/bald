use bald_layout_builtin_segments::has_relro;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_decls::Insert;
use bald_script_sections::{Command, Sections};
use std::num::NonZeroU32;

fn output(name: &[u8], command: Option<NonZeroU32>) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: if command.is_some() { 3 } else { 6 },
        sh_type: 1,
        script_command: command,
        align: 8,
        size: 8,
        entsize: 0,
        addr: 0,
        lma: Default::default(),
        offset: Default::default(),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

#[test]
fn header_plan_uses_the_same_insert_relro_context_as_address_assignment() {
    let outputs = [
        output(b".text", None),
        output(b".init_array", NonZeroU32::new(1)),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    assert!(has_relro(&outputs, &order, false, (false, None)));
    for (anchor, after, expected) in [(".text", true, false), (".got", false, true)] {
        let script = Sections::from_parsed(
            vec![Command::Output(Box::new(
                bald_script_sections::OutputSection {
                    name: ".init_array".into(),
                    ..Default::default()
                },
            ))],
            vec![],
            vec![Insert {
                start: 0,
                end: 1,
                section: anchor.into(),
                after,
            }],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(
            has_relro(&outputs, &order, false, (false, Some(&script))),
            expected
        );
        // LLD's section-name policy is independent of GNU virtual descriptions.
        assert!(has_relro(&outputs, &order, false, (true, Some(&script))));
    }
}

#[test]
fn tls_nobits_does_not_create_insert_relro_but_tls_data_does() {
    let mut outputs = [output(b".text", None), output(b".tbss", None)];
    outputs[1].flags = bald_elf_types::SHF_TLS | bald_elf_types::SHF_WRITE | 2;
    outputs[1].sh_type = bald_elf_types::SHT_NOBITS;
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    for after in [false, true] {
        let script = Sections::from_parsed(
            vec![Command::Output(Box::new(
                bald_script_sections::OutputSection {
                    name: ".xx".into(),
                    ..Default::default()
                },
            ))],
            vec![],
            vec![Insert {
                start: 0,
                end: 1,
                section: ".text".into(),
                after,
            }],
            vec![],
            vec![],
            vec![],
        );
        for now in [false, true] {
            assert!(!has_relro(&outputs, &order, now, (false, Some(&script))));
            outputs[1].name = b".tdata".as_slice().into();
            outputs[1].sh_type = 1;
            assert!(has_relro(&outputs, &order, now, (false, Some(&script))));
            outputs[1].name = b".tbss".as_slice().into();
            outputs[1].sh_type = bald_elf_types::SHT_NOBITS;
        }
    }
}

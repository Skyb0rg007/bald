use bald_elf_types::Arch;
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
    let outputs = [output(b".text", None), output(b".init_array", NonZeroU32::new(1))];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    assert!(has_relro(&outputs, &order, false, (false, None, Arch::X86_64)));
    for (anchor, after, expected) in [(".text", true, false), (".got", false, true)] {
        let script = Sections::from_parsed(
            vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                name: ".init_array".into(),
                ..Default::default()
            }))],
            vec![],
            vec![Insert { start: 0, end: 1, section: anchor.into(), after }],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(has_relro(&outputs, &order, false, (false, Some(&script), Arch::X86_64)), expected);
        // LLD's section-name policy is independent of GNU virtual descriptions.
        assert!(has_relro(&outputs, &order, false, (true, Some(&script), Arch::X86_64)));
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
            vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                name: ".xx".into(),
                ..Default::default()
            }))],
            vec![],
            vec![Insert { start: 0, end: 1, section: ".text".into(), after }],
            vec![],
            vec![],
            vec![],
        );
        for now in [false, true] {
            assert!(!has_relro(&outputs, &order, now, (false, Some(&script), Arch::X86_64)));
            outputs[1].name = b".tdata".as_slice().into();
            outputs[1].sh_type = 1;
            assert!(has_relro(&outputs, &order, now, (false, Some(&script), Arch::X86_64)));
            outputs[1].name = b".tbss".as_slice().into();
            outputs[1].sh_type = bald_elf_types::SHT_NOBITS;
        }
    }
}

#[test]
fn gnu_insert_relro_matches_target_default_script_boundaries() {
    let outputs = [output(b".text", None), output(b".w", NonZeroU32::new(1))];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    // GNU ld 2.44: SPARC moves RELRO_END across .got for -z now,
    // while its writable PLT keeps the cutoff ahead of .data in both modes.
    for (arch, now, anchor, after, expected) in [
        (Arch::Sparc64, false, ".got", false, true),
        (Arch::Sparc64, false, ".got", true, false),
        (Arch::Sparc64, true, ".got", false, true),
        (Arch::Sparc64, true, ".got", true, true),
        (Arch::Sparc64, false, ".data", false, false),
        (Arch::Sparc64, true, ".data", false, false),
        (Arch::Sparc64, true, ".data", true, false),
        (Arch::Arm, false, ".got", false, true),
        (Arch::Arm, false, ".got", true, false),
        (Arch::Arm, true, ".data", false, true),
        (Arch::X86_64, false, ".got", true, true),
        (Arch::X86_64, true, ".data", false, true),
        (Arch::Ppc64, false, ".got", true, true),
        (Arch::Ppc64, true, ".got", true, true),
        (Arch::Ppc64, true, ".data", false, false),
        (Arch::Ppc64V1, true, ".data", false, false),
        (Arch::Sh4, false, ".dynamic", true, true),
        (Arch::Sh4, true, ".dynamic", true, true),
        (Arch::Sh4, true, ".got", false, false),
        (Arch::M68k, false, ".got", false, true),
        (Arch::M68k, false, ".got", true, false),
        (Arch::M68k, true, ".got", true, true),
    ] {
        let script = Sections::from_parsed(
            vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                name: ".w".into(),
                ..Default::default()
            }))],
            vec![],
            vec![Insert { start: 0, end: 1, section: anchor.into(), after }],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(
            has_relro(&outputs, &order, now, (false, Some(&script), arch)),
            expected,
            "{arch:?} now={now} {anchor} after={after}"
        );
    }
}

#[test]
fn eager_flags_keep_ppc64_and_sh4_lazy_slots_outside_insert_relro() {
    let mut outputs = [output(b".text", None), output(b".w", NonZeroU32::new(1))];
    outputs[1].inputs.set_lazy_binding_slots(true);
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    let script = Sections::from_parsed(
        vec![Command::Output(Box::new(bald_script_sections::OutputSection {
            name: ".w".into(),
            ..Default::default()
        }))],
        vec![],
        vec![Insert { start: 0, end: 1, section: ".data.rel.ro".into(), after: true }],
        vec![],
        vec![],
        vec![],
    );
    for arch in [Arch::Ppc64, Arch::Ppc64V1, Arch::Sh4] {
        assert!(!has_relro(&outputs, &order, true, (false, Some(&script), arch)), "{arch:?}");
    }
    assert!(has_relro(&outputs, &order, true, (false, Some(&script), Arch::X86_64)));
}

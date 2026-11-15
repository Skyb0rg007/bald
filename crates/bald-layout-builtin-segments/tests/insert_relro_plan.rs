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

#[test]
fn eager_ppc64_default_slot_storage_is_relro_but_explicit_data_placement_is_not() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
        for now in [false, true] {
            let mut outputs = [output(b".text", None), output(b".plt", None)];
            outputs[1].flags = 3;
            outputs[1].inputs.set_lazy_binding_slots(true);
            let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
            let mut script = Sections::from_parsed(
                vec![],
                vec![],
                vec![Insert { start: 0, end: 0, section: ".text".into(), after: true }],
                vec![],
                vec![],
                vec![],
            );
            script.z.now = now;
            assert_eq!(has_relro(&outputs, &order, now, (false, Some(&script), arch)), now);
            script.replace_commands(vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                name: ".plt".into(),
                ..Default::default()
            }))]);
            script.inserts = vec![Insert { start: 0, end: 1, section: ".data".into(), after: true }];
            outputs[1].script_command = NonZeroU32::new(1);
            assert!(!has_relro(&outputs, &order, now, (false, Some(&script), arch)));
        }
    }
}

#[test]
fn ppc64_address_assignment_preserves_eager_binding_until_insert_relro_classification() {
    use bald_args_elf::Magic;
    use bald_layout_builtin_segments::{BuiltinLayout, layout_reusing};
    use bald_layout_control::{LayoutControl, SeparateCode};
    use bald_layout_placement::Segment;

    for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
        for now in [false, true] {
            for placement in ["default", "self", "after-data", "norelro"] {
                let explicit = matches!(placement, "self" | "after-data");
                let early = now && placement != "norelro";
                let mut outputs = [
                    output(b".dynamic", None),
                    output(b".plt", explicit.then(|| NonZeroU32::new(1).unwrap())),
                    output(b".got", None),
                    output(b".data", None),
                ];
                for section in &mut outputs {
                    section.flags = 3;
                }
                outputs[0].size = 0x220;
                outputs[1].size = 0x30;
                outputs[1].inputs.set_lazy_binding_slots(true);
                let mut script = Sections::from_parsed(
                    if explicit {
                        vec![Command::Output(Box::new(bald_script_sections::OutputSection {
                            name: ".plt".into(),
                            ..Default::default()
                        }))]
                    } else {
                        vec![]
                    },
                    vec![],
                    vec![Insert {
                        start: 0,
                        end: usize::from(explicit),
                        section: if placement == "after-data" { ".data" } else { ".plt" }.into(),
                        after: placement == "after-data",
                    }],
                    vec![],
                    vec![],
                    vec![],
                );
                script.z.now = now;
                script.z.norelro = placement == "norelro";
                let order = if placement == "after-data" {
                    [0, 2, 3, 1]
                } else if early {
                    [0, 1, 2, 3]
                } else {
                    [0, 2, 1, 3]
                }
                .map(OutputSectionId::from_u32);
                let mut segments = vec![Segment {
                    flags: bald_elf_types::PF_R | bald_elf_types::PF_W,
                    first: 0,
                    last: 3,
                    vaddr: 0,
                    paddr: 0,
                    offset: 0,
                    filesz: 0,
                    memsz: 0,
                    align: 0x10000,
                }];
                let (mut start, mut end) = (None, 0);
                layout_reusing(
                    BuiltinLayout {
                        outsecs: &mut outputs,
                        order: &order,
                        segments: &mut segments,
                        section_start: &[],
                        control: &LayoutControl::default(),
                        arch,
                        magic: Magic::Normal,
                        now,
                        got_plt_header: 0,
                        script_addresses: None,
                        scriptless: false,
                        base: &mut 0,
                        page: 0x10000,
                        bss_word: 8,
                        relro_enabled: !script.z.norelro,
                        headerless: false,
                        separate: SeparateCode::Off,
                        headers_apart: false,
                        ld_relro: !script.z.norelro,
                        gnu_insert: Some(&script),
                        vaddr: &mut 0x1000,
                        off: &mut 0x1000,
                        relro_start: &mut start,
                        relro_end: &mut end,
                        relro_pin: None,
                    },
                    None,
                )
                .unwrap();
                let contains = |section: &OutputSection| {
                    start.is_some_and(|start| start <= section.addr && section.addr + section.size <= end)
                };
                assert_eq!(contains(&outputs[1]), early && placement != "after-data", "{arch:?}/{now}/{placement}");
                assert!(!contains(&outputs[3]), "ordinary .data must stay writable: {arch:?}/{now}/{placement}");
                if script.z.norelro {
                    assert!(start.is_none(), "-z norelro must not create a RELRO range");
                }
            }
        }
    }
}

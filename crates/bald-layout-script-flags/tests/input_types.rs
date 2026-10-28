use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_flags::{apply, validate_type};
use bald_output_section_bits::HostedInputs;
use bald_script_sections::OutputSection as Description;

/// `inputs`: bit 0 ordinary inputs, bit 1 merged fragments.
fn output(inputs: u8, sh_type: u32) -> OutputSection {
    let mut hosted = HostedInputs::NONE;
    if inputs & 1 != 0 {
        hosted.add_ordinary();
    }
    if inputs & 2 != 0 {
        hosted.add_merged();
    }
    OutputSection {
        mbind_node: 0,
        name: b".probe".as_slice().into(),
        flags: SHF_ALLOC,
        sh_type,
        script_command: None,
        align: 1,
        size: 1,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: hosted,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn gnu_typed_inputs_override_explicit_type_but_byte_only_outputs_do_not() {
    let description = Description {
        sh_type: Some(0x70000001),
        ..Description::default()
    };
    for inputs in [1, 2, 3] {
        let mut section = output(inputs, SHT_PROGBITS);
        validate_type(&section, &description, false).unwrap();
        apply(&mut section, &description, true, false);
        assert_eq!(section.sh_type, SHT_PROGBITS);
    }
    let mut section = output(0, SHT_PROGBITS);
    apply(&mut section, &description, true, false);
    assert_eq!(section.sh_type, 0x70000001);
}

#[test]
fn lld_accepts_matching_types_and_nobits_conversion_but_rejects_conflicts() {
    for inputs in [1, 2] {
        for (natural, wanted, accepted) in [
            (SHT_PROGBITS, SHT_PROGBITS, true),
            (SHT_PROGBITS, SHT_NOBITS, true),
            (SHT_PROGBITS, 0x70000001, false),
            (SHT_NOBITS, SHT_PROGBITS, false),
            (SHT_NOBITS, SHT_NOBITS, true),
        ] {
            let mut section = output(inputs, natural);
            let description = Description {
                sh_type: Some(wanted),
                ..Description::default()
            };
            assert_eq!(
                validate_type(&section, &description, true).is_ok(),
                accepted
            );
            if accepted {
                apply(&mut section, &description, false, true);
                assert_eq!(section.sh_type, wanted);
            }
        }
    }
    validate_type(
        &output(0, SHT_PROGBITS),
        &Description {
            sh_type: Some(0x70000001),
            ..Description::default()
        },
        true,
    )
    .unwrap();
}

/// GNU ld 2.44 applies `READONLY (TYPE = t)` over typed inputs once data
/// commands give the section contents and READONLY changes the inputs' flags:
/// `.p (READONLY (TYPE = SHT_NOTE)) : { BYTE(1); *(.p) }` over a writable
/// PROGBITS or NOBITS `.p` is NOTE. Without data commands, or over inputs that
/// are already read-only, the inputs' type wins.
#[test]
fn gnu_readonly_type_overrides_writable_inputs_only_with_data_commands() {
    let description = Description {
        readonly: true,
        sh_type: Some(SHT_NOTE),
        ..Description::default()
    };
    for natural in [SHT_PROGBITS, SHT_NOBITS] {
        for (flags, writes_bytes, expected) in [
            (SHF_ALLOC | SHF_WRITE, true, SHT_NOTE),
            (SHF_ALLOC | SHF_WRITE, false, natural),
            (SHF_ALLOC, true, SHT_PROGBITS),
        ] {
            let mut section = output(1, natural);
            section.flags = flags;
            apply(&mut section, &description, writes_bytes, false);
            assert_eq!(
                section.sh_type, expected,
                "{natural} {flags:#x} {writes_bytes}"
            );
            assert_eq!(section.flags & SHF_WRITE, 0);
        }
    }
}

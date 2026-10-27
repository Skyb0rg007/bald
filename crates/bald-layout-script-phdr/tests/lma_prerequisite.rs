use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_phdr::LldLoadLmas;
use bald_script_sections::{Command, Sections};
use std::num::NonZeroU32;

fn script(phdrs: &str, body: &str) -> Sections {
    bald_script_parse::parse_linking_for(
        &format!("{phdrs} MEMORY {{ ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000000 rom : ORIGIN = 0x800000, LENGTH = 0x1000000 }} SECTIONS {{ {body} }}"),
        None, false, true,
    ).unwrap().sections.unwrap()
}

fn output(script: &Sections, command: usize) -> OutputSection {
    let Command::Output(description) = &script.commands()[command] else {
        panic!()
    };
    OutputSection {
        name: description.name.as_bytes().into(),
        flags: 6,
        sh_type: 1,
        script_command: NonZeroU32::new(command as u32 + 1),
        align: 1,
        size: 1,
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
}

#[test]
fn header_at_and_inactive_output_at_do_not_build_section_lma_policy() {
    let script = script(
        "PHDRS { text PT_LOAD AT(0x900000) FLAGS(5); }",
        ".text : { BYTE(1) } :text .unused : AT(0x700000) { *(.absent) }",
    );
    let outputs = [output(&script, 0), output(&script, 1)];
    // The AT description has no materialized output in this walk.
    assert!(
        LldLoadLmas::new(&script, &outputs, &[OutputSectionId::from_u32(0)], false)
            .unwrap()
            .is_none()
    );
    assert!(
        LldLoadLmas::new(
            &script,
            &outputs,
            &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
            false
        )
        .unwrap()
        .is_some()
    );
}

#[test]
fn output_command_identity_controls_duplicate_name_prerequisites() {
    let script = script(
        "PHDRS { text PT_LOAD FLAGS(5); }",
        ".same : { BYTE(1) } :text .same : AT(0x700000) { BYTE(2) } :text",
    );
    let order = [OutputSectionId::from_u32(0)];
    assert!(
        LldLoadLmas::new(&script, &[output(&script, 0)], &order, false)
            .unwrap()
            .is_none()
    );
    assert!(
        LldLoadLmas::new(&script, &[output(&script, 1)], &order, false)
            .unwrap()
            .is_some()
    );
}

#[test]
fn section_at_keeps_first_load_anchor_independent_of_header_at() {
    let script = script(
        "PHDRS { text PT_LOAD AT(0x900000) FLAGS(5); }",
        ".text : AT(0x700000) { BYTE(1) } :text .probe : AT(0x900000) { BYTE(2) } :text",
    );
    let outputs = [output(&script, 0), output(&script, 1)];
    let mut policy = LldLoadLmas::new(
        &script,
        &outputs,
        &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)],
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(policy.place(0, 0x400000, 0x700000), 0x700000);
    assert_eq!(policy.place(1, 0x500000, 0x900000), 0x800000);
}

#[test]
fn load_regions_without_declared_phdrs_keep_stride_and_reset_behavior() {
    let script = script("", ".probe : { BYTE(1) } AT>rom");
    let outputs = [output(&script, 0)];
    let order = [OutputSectionId::from_u32(0)];
    let mut policy = LldLoadLmas::new(&script, &outputs, &order, false)
        .unwrap()
        .unwrap();
    assert_eq!(policy.region(Some(1), 0x500000, 0x800000), 0x800000);
    assert_eq!(policy.region(Some(1), 0x600000, 0x800001), 0x900000);
    assert_eq!(policy.region(None, 0x700000, 0x1100000), 0x1100000);
    assert_eq!(policy.region(Some(1), 0x800000, 0x800002), 0x800002);
    assert!(
        LldLoadLmas::new(&script, &outputs, &order, true)
            .unwrap()
            .is_none()
    );
}

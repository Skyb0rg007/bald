use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{OutSecs, ScriptSecPlan, lld_empty_header};
use bald_output_section_bits::BackendMetadata;

fn plan(section: OutputSectionId) -> ScriptSecPlan {
    ScriptSecPlan {
        input_policy: 0,
        memory_eligible: true,
        zero_contents: false,
        address_sensitive: false,
        out_sec: section,
        subalign: None,
        items: Vec::new(),
        order_groups: Vec::new(),
    }
}

#[test]
fn repeated_class_keeps_its_header_and_is_a_real_predecessor() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .data : { *(.data) } .class2 : { } .tail : { } }",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut out = OutSecs::default();
    let data = out.get_script_sec(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
    out.secs[data].inputs.add_ordinary();
    let class = out.get_script_sec(b".class2", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 1);
    out.secs[class].align = 8;
    out.secs[class].backend_metadata = BackendMetadata::metadata(8, false);
    let tail = out.get_script_sec(b".tail", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 2);
    lld_empty_header(&plan(class), &mut out.secs, &[], &script);
    assert_eq!(out.secs[class].flags, SHF_ALLOC | SHF_EXECINSTR);
    assert_eq!(out.secs[class].align, 8);
    lld_empty_header(&plan(tail), &mut out.secs, &[], &script);
    assert_eq!(out.secs[tail].flags, SHF_ALLOC);
}

#[test]
fn data_only_info_does_not_replace_the_last_real_host() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .text : { *(.text) } .info (INFO) : { BYTE(1) } .tail : { } }",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut out = OutSecs::default();
    let text = out.get_script_sec(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 0);
    out.secs[text].inputs.add_ordinary();
    let info = out.get_script_sec(b".info", SHF_WRITE, SHT_PROGBITS, 1);
    out.secs[info].size = 1;
    let tail = out.get_script_sec(b".tail", SHF_WRITE, SHT_PROGBITS, 2);
    lld_empty_header(&plan(info), &mut out.secs, &[], &script);
    assert!(!out.secs[info].backend_metadata.produced());
    lld_empty_header(&plan(tail), &mut out.secs, &[], &script);
    assert_eq!(out.secs[tail].flags, SHF_ALLOC);
}

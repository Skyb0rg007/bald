use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{OutSecs, ScriptSecPlan, by_command, lld_empty_header};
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
    let by = by_command(&out.secs);
    lld_empty_header(&plan(class), &mut out.secs, &[], &script, (&[], &by));
    assert_eq!(out.secs[class].flags, SHF_ALLOC | SHF_EXECINSTR);
    assert_eq!(out.secs[class].align, 8);
    let by = by_command(&out.secs);
    lld_empty_header(&plan(tail), &mut out.secs, &[], &script, (&[], &by));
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
    let by = by_command(&out.secs);
    lld_empty_header(&plan(info), &mut out.secs, &[], &script, (&[], &by));
    assert!(!out.secs[info].backend_metadata.produced());
    let by = by_command(&out.secs);
    lld_empty_header(&plan(tail), &mut out.secs, &[], &script, (&[], &by));
    assert_eq!(out.secs[tail].flags, SHF_ALLOC);
}

#[test]
fn insert_uses_real_predecessor_including_builtin_outputs() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .heap (NOLOAD) : { . += 64; } } INSERT AFTER .data;",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut out = OutSecs::default();
    let ro = out.get_sec(b".rodata", SHF_ALLOC, SHT_PROGBITS);
    out.secs[ro].inputs.add_ordinary();
    let data = out.get_sec(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    out.secs[data].inputs.add_ordinary();
    let heap = out.get_script_sec(b".heap", SHF_ALLOC, SHT_PROGBITS, 0);
    for (order, flags) in [([ro, data, heap], SHF_ALLOC | SHF_WRITE), ([ro, heap, data], SHF_ALLOC)] {
        lld_empty_header(&plan(heap), &mut out.secs, &[], &script, (&order, &[]));
        assert_eq!(out.secs[heap].flags, flags);
        assert_eq!(out.secs[heap].sh_type, bald_elf_types::SHT_NOBITS);
    }
}

#[test]
fn script_description_cannot_adopt_a_preserved_comdat_member() {
    use bald_elf_types::SHF_GROUP;
    let mut out = OutSecs::default();
    let grouped = out.add_unique(b"records", SHF_ALLOC | SHF_WRITE | SHF_GROUP, SHT_PROGBITS);
    out.by_name.insert(b"records".as_slice().into(), grouped);
    let ordinary = out.get_script_sec(b"records", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
    assert_ne!(grouped, ordinary);
    assert_eq!(out.secs[grouped].flags, SHF_ALLOC | SHF_WRITE | SHF_GROUP);
    assert_eq!(out.secs[ordinary].flags, SHF_ALLOC | SHF_WRITE);
    assert_eq!(out.by_name[b"records".as_slice()], ordinary);
    assert_eq!(out.get_script_sec(b"records", SHF_ALLOC, SHT_PROGBITS, 0), ordinary);
}

#[test]
fn empty_bss_input_retains_its_storage_after_no_op_alignment() {
    use bald_elf_types::SHT_NOBITS;
    for nonalloc in [false, true] {
        let script = bald_script_parse::parse_linking_for(
            &format!("SECTIONS {{ .bss {} : {{ *(.bss) . = ALIGN(4); }} }}", if nonalloc { "(INFO)" } else { "" }),
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut out = OutSecs::default();
        let bss = out.get_script_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 0);
        out.secs[bss].inputs.add_ordinary();
        bald_layout_script_types::update_output_size(&plan(bss), &mut out.secs[bss], 0, &[], false, &script, 0);
        assert_eq!(out.secs[bss].size, 0);
        assert_eq!(out.secs[bss].flags, SHF_WRITE | if nonalloc { 0 } else { SHF_ALLOC });
        assert_eq!(out.secs[bss].sh_type, if nonalloc { SHT_PROGBITS } else { SHT_NOBITS });
    }
}

#[test]
fn gnu_inputless_insert_alignment_keeps_real_padding_and_reservations_allocate() {
    use bald_elf_types::SHT_NOBITS;
    use bald_layout_script_types::{ScriptItem, update_output_size};
    for (statement, item, size) in
        [(". = ALIGN(64);", ScriptItem::Align(64), 16), (". += 16;", ScriptItem::Advance(16), 16)]
    {
        let script =
            bald_script_parse::parse(&format!("SECTIONS {{ .table : {{ {statement} }} }} INSERT AFTER .rodata;"))
                .unwrap()
                .sections
                .unwrap();
        let mut out = OutSecs::default();
        let table = out.get_script_sec(b".table", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 0);
        let mut body = plan(table);
        body.items.push(item);
        update_output_size(&body, &mut out.secs[table], 16, &[], false, &script, 0);
        assert_eq!(out.secs[table].size, size);
        assert_eq!(out.secs[table].flags & SHF_ALLOC != 0, size != 0);
    }
}

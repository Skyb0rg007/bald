use bald_script_sections::Command;

#[test]
fn lld_applies_insert_to_the_complete_script_in_either_order() {
    let full = "SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } }";
    let insert = "SECTIONS { .foo : { BYTE(1) } } INSERT AFTER .text;";
    for text in [format!("{full} {insert}"), format!("{insert} {full}")] {
        let sections = bald_script_parse::parse_linking_for(&text, None, false, true)
            .unwrap()
            .sections
            .unwrap();
        assert!(sections.inserts.is_empty());
        assert_eq!(
            sections
                .commands()
                .iter()
                .filter_map(Command::output)
                .map(|o| o.name.as_bytes())
                .collect::<Vec<_>>(),
            [b".text".as_slice(), b".foo", b".data"]
        );
    }
}

#[test]
fn queued_inserts_can_target_a_later_group_without_moving_its_inserted_neighbor() {
    let sections = bald_script_parse::parse_linking_for(
        "SECTIONS { .a : { BYTE(1) } } INSERT AFTER .b; SECTIONS { .b : { BYTE(2) } } INSERT AFTER .text; SECTIONS { .text : { *(.text) } .data : { *(.data) } }",
        None, false, true,
    ).unwrap().sections.unwrap();
    assert_eq!(
        sections
            .commands()
            .iter()
            .filter_map(Command::output)
            .map(|o| o.name.as_bytes())
            .collect::<Vec<_>>(),
        [b".a".as_slice(), b".text", b".b", b".data"]
    );
}

use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_insert_contract::{bounds, empty_group_position, empty_label};
use bald_layout_script_types::OutSecs;
use std::num::NonZeroU32;

#[test]
fn absent_default_anchor_keeps_an_inputless_group_between_its_neighbors() {
    let script = bald_script_parse::parse(
        "SECTIONS { .tbl : { start = .; KEEP(*(.tbl)) end = .; } } INSERT AFTER .data.rel.ro;",
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = OutSecs::default();
    let fini = outputs.add_unique(b".fini_array", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let dynamic = outputs.add_unique(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    assert_eq!(
        empty_group_position(&script, Arch::X86_64, &outputs.secs, &[fini, dynamic, data], b".data.rel.ro", true),
        Some(1)
    );
}

#[test]
fn removed_addressed_marker_advances_image_bounds_but_keeps_the_emitted_owner() {
    for declaration in [".image_end ALIGN(4096) :", ".image_end : ALIGN(4096)"] {
        let script =
            bald_script_parse::parse(&format!("SECTIONS {{ {declaration} {{ image_end = .; }} }} INSERT AFTER .bss;"))
                .unwrap()
                .sections
                .unwrap();
        let mut outputs = OutSecs::default();
        let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        outputs.secs[bss].addr = 0x4020;
        outputs.secs[bss].size = 0x150;
        let marker = outputs.add_unique(b".image_end", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        outputs.secs[marker].addr = 0x5000;
        outputs.secs[marker].script_command = NonZeroU32::new(1);
        // The final section table omitted the empty description.
        let values =
            bounds::evaluate(Some(&script), &outputs.secs, &[bss], Arch::X86_64, (0x4000, 1, false, 1)).unwrap();
        assert_eq!(values.image, 0x5000);
        assert_eq!(values.owner(b"_end"), Some(bss));
    }
}

#[test]
fn zero_dot_advance_does_not_supply_load_permissions() {
    let script =
        bald_script_parse::parse("SECTIONS { .reserve : { start = .; . += 0; end = .; } } INSERT AFTER .text;")
            .unwrap()
            .sections
            .unwrap();
    let mut outputs = OutSecs::default();
    let reserve = outputs.add_unique(b".reserve", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[reserve].script_command = NonZeroU32::new(1);
    assert!(empty_label(Some(&script), &outputs.secs[reserve]));
    outputs.secs[reserve].size = 1;
    assert!(!empty_label(Some(&script), &outputs.secs[reserve]));
}

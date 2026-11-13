use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_insert_contract::bounds::{evaluate, replay_assignments};
use bald_layout_script_types::OutSecs;
use std::num::NonZeroU32;

#[test]
fn kept_empty_inputs_advance_bounds_but_removed_labels_do_not() {
    for keep in [false, true] {
        let selector = |name: &str| {
            if keep { format!("KEEP(*({name}))") } else { format!("*({name})") }
        };
        let script = bald_script_parse::parse(&format!(
            "SECTIONS {{ .data_end : {{ {} }} }} INSERT AFTER .data;\n\
             SECTIONS {{ .image_end : {{ {} }} }} INSERT AFTER .bss;",
            selector(".data_end"),
            selector(".image_end"),
        ))
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = OutSecs::default();
        let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let data_end = outputs.add_unique(b".data_end", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        let image_end = outputs.add_unique(b".image_end", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        for (id, address, size, alignment) in
            [(data, 0x1000, 3, 1), (data_end, 0x1008, 0, 8), (bss, 0x1020, 100, 32), (image_end, 0x10c0, 0, 64)]
        {
            outputs.secs[id].addr = address;
            outputs.secs[id].size = size;
            outputs.secs[id].align = alignment;
            outputs.secs[id].inputs.add_ordinary();
        }
        for (command, id) in [data_end, image_end].into_iter().enumerate() {
            outputs.secs[id].script_command = NonZeroU32::new(command as u32 + 1);
        }
        let order = [data, data_end, bss, image_end];
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let bounds = evaluate(Some(&script), &outputs.secs, &order, arch, (0x1000, 1, false, 32)).unwrap();
            assert_eq!(bounds.file, if keep { 0x1008 } else { 0x1003 });
            assert_eq!(bounds.image, if keep { 0x10c0 } else { 0x1088 });
            let mut values = rustc_hash::FxHashMap::default();
            replay_assignments(&script, &outputs.secs, &order, arch, (0, 0x1008), (1, false), &mut values);
            assert_eq!(values[b"_end".as_slice()], if keep { 0x10c0 } else { 0x1088 });
        }
    }
}

#[test]
fn empty_keep_without_inputs_and_zero_reservations_do_not_own_permissions() {
    for body in
        ["start = .; KEEP(*(.table)) stop = .;", "start = .; . += 0; stop = .;", "start = .; . = . + 0; stop = .;"]
    {
        let script = bald_script_parse::parse(&format!("SECTIONS {{ .table : {{ {body} }} }} INSERT AFTER .text;"))
            .unwrap()
            .sections
            .unwrap();
        let mut outputs = OutSecs::default();
        let table = outputs.get_script_sec(b".table", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 0);
        assert!(bald_layout_insert_contract::empty_label(Some(&script), &outputs.secs[table]), "{body}");
        outputs.secs[table].size = 1;
        assert!(!bald_layout_insert_contract::empty_label(Some(&script), &outputs.secs[table]), "{body}");
    }
}

#[test]
fn body_alignment_is_not_classified_as_an_unconditional_empty_label() {
    let script = bald_script_parse::parse(
        "SECTIONS { .table : { . = ALIGN(64); start = .; KEEP(*(.table)) stop = .; } } INSERT AFTER .text;",
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = OutSecs::default();
    let table = outputs.get_script_sec(b".table", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 0);
    // GNU 2.44 can retain actual padding. A provisional zero size does not
    // license discarding this body's alignment or its eventual allocation.
    assert!(!bald_layout_insert_contract::empty_label(Some(&script), &outputs.secs[table]));
    assert!(bald_layout_insert_contract::empty_load_permissions(Some(&script), &outputs.secs[table]));
    outputs.secs[table].size = 1;
    assert!(!bald_layout_insert_contract::empty_load_permissions(Some(&script), &outputs.secs[table]));
}

#[test]
fn output_alignment_of_removed_input_labels_does_not_align_the_image() {
    for keep in [false, true] {
        let input = if keep { "KEEP(*(.hooks))" } else { "*(.hooks)" };
        let script = bald_script_parse::parse(&format!(
            "SECTIONS {{ .hooks : ALIGN(65536) {{ {input} }} }} INSERT BEFORE .data;"
        ))
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = OutSecs::default();
        let hooks = outputs.get_script_sec(b".hooks", SHF_ALLOC, SHT_PROGBITS, 0);
        outputs.secs[hooks].align = 65536;
        outputs.secs[hooks].inputs.add_ordinary();
        assert_eq!(bald_layout_insert_contract::empty_label(Some(&script), &outputs.secs[hooks]), !keep);
        assert_eq!(
            bald_layout_insert_contract::packing_alignment(Some(&script), &outputs.secs[hooks]),
            if keep { 65536 } else { 1 }
        );
        outputs.secs[hooks].size = 1;
        assert!(!bald_layout_insert_contract::empty_label(Some(&script), &outputs.secs[hooks]));
    }
}

#[test]
fn removed_group_after_an_absent_default_anchor_runs_before_the_next_statement() {
    let script = bald_script_parse::parse(
        "SECTIONS { .table : { start = .; KEEP(*(.table)) stop = .; } } INSERT AFTER .data.rel.ro;",
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = OutSecs::default();
    let array = outputs.add_unique(b".fini_array", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let dynamic = outputs.add_unique(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    assert_eq!(
        bald_layout_insert_contract::empty_group_position(
            &script,
            Arch::X86_64,
            &outputs.secs,
            &[array, dynamic, bss],
            b".data.rel.ro",
            true
        ),
        Some(1)
    );
}

#[test]
fn removed_aligned_marker_still_advances_the_default_image_bound() {
    let script =
        bald_script_parse::parse("SECTIONS { .image_end ALIGN(0x1000) : { image_end = .; } } INSERT AFTER .bss;")
            .unwrap()
            .sections
            .unwrap();
    let mut outputs = OutSecs::default();
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[bss].addr = 0x4020;
    outputs.secs[bss].size = 0x180;
    let marker = outputs.get_script_sec(b".image_end", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
    outputs.secs[marker].addr = 0x5000;
    for order in [vec![bss, marker], vec![bss]] {
        let bounds = evaluate(Some(&script), &outputs.secs, &order, Arch::X86_64, (0x4000, 1, false, 1)).unwrap();
        assert_eq!(bounds.image, 0x5000);
    }
}

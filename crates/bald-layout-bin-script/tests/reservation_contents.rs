use bald_elf_types::{SHF_ALLOC, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_bin_names::SyntheticNotes;
use bald_layout_bin_script::apply_script_order;
use bald_layout_script_types::OutSecs;

#[test]
fn lld_reservations_have_file_contents_before_geometry_is_assigned() {
    for (lld, qualifier, expected) in
        [(true, "", SHT_PROGBITS), (true, "(NOLOAD)", SHT_NOBITS), (false, "", SHT_NOBITS)]
    {
        let script = bald_script_parse::parse_linking_for(
            &format!(
                "SECTIONS {{ .heap {qualifier} : {{ heap_start = .; . += 0x3000; heap_end = .; }} }} INSERT AFTER .bss;"
            ),
            None,
            false,
            lld,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = OutSecs::default();
        apply_script_order(&script, &mut outputs, &[], 4096, &[], &[], (false, lld, SyntheticNotes::default()))
            .unwrap();
        let heap = outputs.secs.iter().find(|section| section.name.as_ref() == b".heap").unwrap();
        assert_eq!(heap.sh_type, expected, "lld={lld} {qualifier}");
        assert_ne!(heap.flags & SHF_ALLOC, 0);
    }
}

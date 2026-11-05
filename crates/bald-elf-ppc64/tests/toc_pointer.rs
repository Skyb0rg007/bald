use bald_elf_ppc64::toc_pointer;

#[test]
fn gnu_custom_scripts_round_the_first_table_while_lld_uses_its_got() {
    // GNU ld 2.44 reference links with nonaligned script VMAs and two tables.
    assert_eq!(toc_pointer(0x10012370, Some(0x10012368), false), 0x1001a300);
    assert_eq!(toc_pointer(0x10012420, Some(0x10012418), false), 0x1001a400);
    assert_eq!(toc_pointer(0x10012368, Some(0x10012370), false), 0x1001a300);
    assert_eq!(toc_pointer(0x10012370, None, false), 0x1001a300);
    assert_eq!(toc_pointer(0x10012370, Some(0x10012368), true), 0x1001a370);
}

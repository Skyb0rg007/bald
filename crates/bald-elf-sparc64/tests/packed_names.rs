//! Frozen source2c7 diagnostic spellings, including every indexed slot.

#[test]
fn frozen_relocation_name_numbering_and_fallbacks_agree() {
    let names: Vec<_> = include_str!("frozen/relocation-names.txt").lines().collect();
    assert_eq!(names.len(), 88);
    for number in (0..=511_u32).chain([u32::MAX, u32::MAX - 1]) {
        let kind = number & 0xff;
        let expected = match kind {
            // Newly supported compare-and-branch relocation (GNU psABI #88).
            88 => "R_SPARC_WDISP10".to_owned(),
            248 => "R_SPARC_JMP_IREL".to_owned(),
            249 => "R_SPARC_IRELATIVE".to_owned(),
            _ => names.get(kind as usize).map_or_else(|| format!("R_SPARC_<{kind}>"), |name| (*name).to_owned()),
        };
        assert_eq!(bald_elf_sparc64::rtype_name(number), expected, "number={number}");
    }
}

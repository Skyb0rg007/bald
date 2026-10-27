//! Frozen source2c7 diagnostic spellings, including every indexed slot.

#[test]
fn frozen_relocation_name_numbering_and_fallbacks_agree() {
    let names: Vec<_> = include_str!("frozen/relocation-names.txt")
        .lines()
        .collect();
    assert_eq!(names.len(), 66);
    for number in (0..=511_u32).chain([u32::MAX, u32::MAX - 1]) {
        let kind = number;
        let expected = names
            .get(kind as usize)
            .map_or_else(|| format!("R_390_<{kind}>"), |name| (*name).to_owned());
        assert_eq!(
            bald_elf_s390x::rtype_name(number),
            expected,
            "number={number}"
        );
    }
}

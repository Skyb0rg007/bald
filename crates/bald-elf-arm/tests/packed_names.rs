//! Frozen source2c7 diagnostic spellings, including every indexed slot.

#[test]
fn frozen_relocation_name_numbering_and_fallbacks_agree() {
    let names: Vec<_> = include_str!("frozen/relocation-names.txt")
        .lines()
        .collect();
    assert_eq!(names.len(), 139);
    for number in (0..=511_u32).chain([u32::MAX, u32::MAX - 1]) {
        let kind = number;
        let expected = match kind {
            160 => "R_ARM_IRELATIVE".to_owned(),
            161 => "R_ARM_GOTFUNCDESC".to_owned(),
            162 => "R_ARM_GOTOFFFUNCDESC".to_owned(),
            163 => "R_ARM_FUNCDESC".to_owned(),
            164 => "R_ARM_FUNCDESC_VALUE".to_owned(),
            165 => "R_ARM_TLS_GD32_FDPIC".to_owned(),
            166 => "R_ARM_TLS_LDM32_FDPIC".to_owned(),
            167 => "R_ARM_TLS_IE32_FDPIC".to_owned(),
            249 => "R_ARM_RXPC25".to_owned(),
            250 => "R_ARM_RSBREL32".to_owned(),
            251 => "R_ARM_THM_RPC22".to_owned(),
            252 => "R_ARM_RREL32".to_owned(),
            253 => "R_ARM_RABS32".to_owned(),
            254 => "R_ARM_RPC24".to_owned(),
            255 => "R_ARM_RBASE".to_owned(),
            _ => names
                .get(kind as usize)
                .map_or_else(|| format!("R_ARM_<{kind}>"), |name| (*name).to_owned()),
        };
        assert_eq!(
            bald_elf_arm::names::rtype_name(number),
            expected,
            "number={number}"
        );
    }
}

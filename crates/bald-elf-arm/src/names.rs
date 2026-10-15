//! Relocation names, for diagnostics: every type AAELF32 assigns, spelled
//! as binutils' readelf spells them.

/// Types 0 to 138, by number.
#[rustfmt::skip]
const NAMES: [&str; 139] = [
    "R_ARM_NONE", "R_ARM_PC24", "R_ARM_ABS32", "R_ARM_REL32", "R_ARM_LDR_PC_G0", "R_ARM_ABS16",
    "R_ARM_ABS12", "R_ARM_THM_ABS5", "R_ARM_ABS8", "R_ARM_SBREL32", "R_ARM_THM_CALL",
    "R_ARM_THM_PC8", "R_ARM_BREL_ADJ", "R_ARM_TLS_DESC", "R_ARM_THM_SWI8", "R_ARM_XPC25",
    "R_ARM_THM_XPC22", "R_ARM_TLS_DTPMOD32", "R_ARM_TLS_DTPOFF32", "R_ARM_TLS_TPOFF32",
    "R_ARM_COPY", "R_ARM_GLOB_DAT", "R_ARM_JUMP_SLOT", "R_ARM_RELATIVE", "R_ARM_GOTOFF32",
    "R_ARM_BASE_PREL", "R_ARM_GOT_BREL", "R_ARM_PLT32", "R_ARM_CALL", "R_ARM_JUMP24",
    "R_ARM_THM_JUMP24", "R_ARM_BASE_ABS", "R_ARM_ALU_PCREL7_0", "R_ARM_ALU_PCREL15_8",
    "R_ARM_ALU_PCREL23_15", "R_ARM_LDR_SBREL_11_0", "R_ARM_ALU_SBREL_19_12",
    "R_ARM_ALU_SBREL_27_20", "R_ARM_TARGET1", "R_ARM_SBREL31", "R_ARM_V4BX", "R_ARM_TARGET2",
    "R_ARM_PREL31", "R_ARM_MOVW_ABS_NC", "R_ARM_MOVT_ABS", "R_ARM_MOVW_PREL_NC", "R_ARM_MOVT_PREL",
    "R_ARM_THM_MOVW_ABS_NC", "R_ARM_THM_MOVT_ABS", "R_ARM_THM_MOVW_PREL_NC", "R_ARM_THM_MOVT_PREL",
    "R_ARM_THM_JUMP19", "R_ARM_THM_JUMP6", "R_ARM_THM_ALU_PREL_11_0", "R_ARM_THM_PC12",
    "R_ARM_ABS32_NOI", "R_ARM_REL32_NOI", "R_ARM_ALU_PC_G0_NC", "R_ARM_ALU_PC_G0",
    "R_ARM_ALU_PC_G1_NC", "R_ARM_ALU_PC_G1", "R_ARM_ALU_PC_G2", "R_ARM_LDR_PC_G1",
    "R_ARM_LDR_PC_G2", "R_ARM_LDRS_PC_G0", "R_ARM_LDRS_PC_G1", "R_ARM_LDRS_PC_G2",
    "R_ARM_LDC_PC_G0", "R_ARM_LDC_PC_G1", "R_ARM_LDC_PC_G2", "R_ARM_ALU_SB_G0_NC",
    "R_ARM_ALU_SB_G0", "R_ARM_ALU_SB_G1_NC", "R_ARM_ALU_SB_G1", "R_ARM_ALU_SB_G2",
    "R_ARM_LDR_SB_G0", "R_ARM_LDR_SB_G1", "R_ARM_LDR_SB_G2", "R_ARM_LDRS_SB_G0",
    "R_ARM_LDRS_SB_G1", "R_ARM_LDRS_SB_G2", "R_ARM_LDC_SB_G0", "R_ARM_LDC_SB_G1",
    "R_ARM_LDC_SB_G2", "R_ARM_MOVW_BREL_NC", "R_ARM_MOVT_BREL", "R_ARM_MOVW_BREL",
    "R_ARM_THM_MOVW_BREL_NC", "R_ARM_THM_MOVT_BREL", "R_ARM_THM_MOVW_BREL", "R_ARM_TLS_GOTDESC",
    "R_ARM_TLS_CALL", "R_ARM_TLS_DESCSEQ", "R_ARM_THM_TLS_CALL", "R_ARM_PLT32_ABS",
    "R_ARM_GOT_ABS", "R_ARM_GOT_PREL", "R_ARM_GOT_BREL12", "R_ARM_GOTOFF12", "R_ARM_GOTRELAX",
    "R_ARM_GNU_VTENTRY", "R_ARM_GNU_VTINHERIT", "R_ARM_THM_JUMP11", "R_ARM_THM_JUMP8",
    "R_ARM_TLS_GD32", "R_ARM_TLS_LDM32", "R_ARM_TLS_LDO32", "R_ARM_TLS_IE32", "R_ARM_TLS_LE32",
    "R_ARM_TLS_LDO12", "R_ARM_TLS_LE12", "R_ARM_TLS_IE12GP", "R_ARM_PRIVATE_0", "R_ARM_PRIVATE_1",
    "R_ARM_PRIVATE_2", "R_ARM_PRIVATE_3", "R_ARM_PRIVATE_4", "R_ARM_PRIVATE_5", "R_ARM_PRIVATE_6",
    "R_ARM_PRIVATE_7", "R_ARM_PRIVATE_8", "R_ARM_PRIVATE_9", "R_ARM_PRIVATE_10",
    "R_ARM_PRIVATE_11", "R_ARM_PRIVATE_12", "R_ARM_PRIVATE_13", "R_ARM_PRIVATE_14",
    "R_ARM_PRIVATE_15", "R_ARM_ME_TOO", "R_ARM_THM_TLS_DESCSEQ16", "R_ARM_THM_TLS_DESCSEQ32",
    "R_ARM_THM_GOT_BREL12", "R_ARM_THM_ALU_ABS_G0_NC", "R_ARM_THM_ALU_ABS_G1_NC",
    "R_ARM_THM_ALU_ABS_G2_NC", "R_ARM_THM_ALU_ABS_G3_NC", "R_ARM_THM_BF16", "R_ARM_THM_BF12",
    "R_ARM_THM_BF18",
];

/// A relocation's name, or `R_ARM_<n>` for a number AAELF32 leaves free.
pub fn rtype_name(rtype: u32) -> String {
    let name = match rtype {
        160 => "R_ARM_IRELATIVE",
        161 => "R_ARM_GOTFUNCDESC",
        162 => "R_ARM_GOTOFFFUNCDESC",
        163 => "R_ARM_FUNCDESC",
        164 => "R_ARM_FUNCDESC_VALUE",
        165 => "R_ARM_TLS_GD32_FDPIC",
        166 => "R_ARM_TLS_LDM32_FDPIC",
        167 => "R_ARM_TLS_IE32_FDPIC",
        249 => "R_ARM_RXPC25",
        250 => "R_ARM_RSBREL32",
        251 => "R_ARM_THM_RPC22",
        252 => "R_ARM_RREL32",
        253 => "R_ARM_RABS32",
        254 => "R_ARM_RPC24",
        255 => "R_ARM_RBASE",
        _ => match NAMES.get(rtype as usize) {
            Some(name) => name,
            None => return format!("R_ARM_<{rtype}>"),
        },
    };
    name.into()
}

#[cfg(test)]
mod tests {
    use super::rtype_name;

    #[test]
    fn names_follow_their_numbers() {
        assert_eq!(rtype_name(crate::R_ARM_THM_JUMP19), "R_ARM_THM_JUMP19");
        assert_eq!(rtype_name(crate::R_ARM_TLS_LE32), "R_ARM_TLS_LE32");
        assert_eq!(
            rtype_name(crate::R_ARM_THM_TLS_DESCSEQ32),
            "R_ARM_THM_TLS_DESCSEQ32"
        );
        assert_eq!(
            rtype_name(bald_elf_types::R_ARM_IRELATIVE),
            "R_ARM_IRELATIVE"
        );
        assert_eq!(rtype_name(135), "R_ARM_THM_ALU_ABS_G3_NC");
        assert_eq!(rtype_name(200), "R_ARM_<200>");
    }
}

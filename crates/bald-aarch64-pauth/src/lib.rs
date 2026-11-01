//! AArch64 ELF pointer authentication relocation numbers and signing schemas.
pub const R_AARCH64_AUTH_ABS64: u32 = 580;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G0: u32 = 581;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G0_NC: u32 = 582;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G1: u32 = 583;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G1_NC: u32 = 584;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G2: u32 = 585;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G2_NC: u32 = 586;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G3: u32 = 587;
pub const R_AARCH64_AUTH_GOT_LD_PREL19: u32 = 588;
pub const R_AARCH64_AUTH_LD64_GOTOFF_LO15: u32 = 589;
pub const R_AARCH64_AUTH_ADR_GOT_PAGE: u32 = 590;
pub const R_AARCH64_AUTH_LD64_GOT_LO12_NC: u32 = 591;
pub const R_AARCH64_AUTH_LD64_GOTPAGE_LO15: u32 = 592;
pub const R_AARCH64_AUTH_GOT_ADD_LO12_NC: u32 = 593;
pub const R_AARCH64_AUTH_GOT_ADR_PREL_LO21: u32 = 594;
pub const R_AARCH64_AUTH_TLSDESC_ADR_PAGE21: u32 = 595;
pub const R_AARCH64_AUTH_TLSDESC_LD64_LO12: u32 = 596;
pub const R_AARCH64_AUTH_TLSDESC_ADD_LO12: u32 = 597;
pub const R_AARCH64_AUTH_TLSDESC_CALL: u32 = 598;
pub const R_AARCH64_AUTH_RELATIVE: u32 = 1041;
pub const R_AARCH64_AUTH_GLOB_DAT: u32 = 1042;
pub const R_AARCH64_AUTH_TLSDESC: u32 = 1043;
pub const R_AARCH64_AUTH_IRELATIVE: u32 = 1044;
pub const SHT_AARCH64_AUTH_RELR: u32 = 0x7000_0004;
pub const DT_AARCH64_AUTH_RELRSZ: i64 = 0x7000_0011;
pub const DT_AARCH64_AUTH_RELR: i64 = 0x7000_0012;
pub const DT_AARCH64_AUTH_RELRENT: i64 = 0x7000_0013;

/// The upper 32 bits of a PAuth place, including reserved producer bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schema(u64);
impl Schema {
    pub const fn from_encoded(word: u64) -> Self {
        Self(word & 0xffff_ffff_0000_0000)
    }
    pub const fn encoded(self) -> u64 {
        self.0
    }
    pub const fn with_addend(self, addend: u32) -> u64 {
        self.0 | addend as u64
    }
}

/// Diagnostic vocabulary uses integer offsets, without process-loader fixups.
pub fn relocation_name(rtype: u32) -> Option<&'static str> {
    let index = match rtype {
        580..=598 => rtype - 580,
        1041..=1044 => rtype - 1041 + 19,
        _ => return None,
    } as usize;
    const NAMES: &str = "R_AARCH64_AUTH_ABS64R_AARCH64_AUTH_MOVW_GOTOFF_G0R_AARCH64_AUTH_MOVW_GOTOFF_G0_NCR_AARCH64_AUTH_MOVW_GOTOFF_G1R_AARCH64_AUTH_MOVW_GOTOFF_G1_NCR_AARCH64_AUTH_MOVW_GOTOFF_G2R_AARCH64_AUTH_MOVW_GOTOFF_G2_NCR_AARCH64_AUTH_MOVW_GOTOFF_G3R_AARCH64_AUTH_GOT_LD_PREL19R_AARCH64_AUTH_LD64_GOTOFF_LO15R_AARCH64_AUTH_ADR_GOT_PAGER_AARCH64_AUTH_LD64_GOT_LO12_NCR_AARCH64_AUTH_LD64_GOTPAGE_LO15R_AARCH64_AUTH_GOT_ADD_LO12_NCR_AARCH64_AUTH_GOT_ADR_PREL_LO21R_AARCH64_AUTH_TLSDESC_ADR_PAGE21R_AARCH64_AUTH_TLSDESC_LD64_LO12R_AARCH64_AUTH_TLSDESC_ADD_LO12R_AARCH64_AUTH_TLSDESC_CALLR_AARCH64_AUTH_RELATIVER_AARCH64_AUTH_GLOB_DATR_AARCH64_AUTH_TLSDESCR_AARCH64_AUTH_IRELATIVE";
    const OFFSETS: &[u16] = &[
        0, 20, 49, 81, 110, 142, 171, 203, 232, 260, 291, 318, 349, 381, 411, 443, 476, 508, 539, 566, 589, 612, 634,
        658,
    ];
    Some(&NAMES[usize::from(OFFSETS[index])..usize::from(OFFSETS[index + 1])])
}

#[cfg(test)]
mod tests {
    use super::Schema;
    #[test]
    fn schemas_preserve_all_keys_diversifiers_and_reserved_bits() {
        for upper in [0, 0x8000_0000u32, 0x1234, 0xffff_ffff] {
            let schema = Schema::from_encoded((u64::from(upper) << 32) | 0xdead_beef);
            assert_eq!(schema.encoded(), u64::from(upper) << 32);
            assert_eq!(schema.with_addend(17), (u64::from(upper) << 32) | 17);
        }
    }
}

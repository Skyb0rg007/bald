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

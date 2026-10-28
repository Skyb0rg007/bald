//! AArch64 authenticated relocation numbers from AAELF64 and PAuthABI64.
pub const R_AARCH64_AUTH_ABS64: u32 = 0x244;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G0: u32 = 0x245;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G0_NC: u32 = 0x246;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G1: u32 = 0x247;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G1_NC: u32 = 0x248;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G2: u32 = 0x249;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G2_NC: u32 = 0x24a;
pub const R_AARCH64_AUTH_MOVW_GOTOFF_G3: u32 = 0x24b;
pub const R_AARCH64_AUTH_GOT_LD_PREL19: u32 = 0x24c;
pub const R_AARCH64_AUTH_LD64_GOTOFF_LO15: u32 = 0x24d;
pub const R_AARCH64_AUTH_ADR_GOT_PAGE: u32 = 0x24e;
pub const R_AARCH64_AUTH_LD64_GOT_LO12_NC: u32 = 0x24f;
pub const R_AARCH64_AUTH_LD64_GOTPAGE_LO15: u32 = 0x250;
pub const R_AARCH64_AUTH_GOT_ADD_LO12_NC: u32 = 0x251;
pub const R_AARCH64_AUTH_GOT_ADR_PREL_LO21: u32 = 0x252;
pub const R_AARCH64_AUTH_TLSDESC_ADR_PAGE21: u32 = 0x253;
pub const R_AARCH64_AUTH_TLSDESC_LD64_LO12: u32 = 0x254;
pub const R_AARCH64_AUTH_TLSDESC_ADD_LO12: u32 = 0x255;
pub const R_AARCH64_AUTH_RELATIVE: u32 = 0x411;
pub const R_AARCH64_AUTH_GLOB_DAT: u32 = 0x412;
pub const R_AARCH64_AUTH_TLSDESC: u32 = 0x413;
pub const R_AARCH64_AUTH_IRELATIVE: u32 = 0x414;
pub const R_AARCH64_AUTH_TLSDESC_CALL: u32 = 598;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Absolute,
    Address,
    Descriptor,
}
#[inline]
pub fn kind(rtype: u32) -> Option<Kind> {
    match rtype {
        R_AARCH64_AUTH_ABS64 => Some(Kind::Absolute),
        R_AARCH64_AUTH_MOVW_GOTOFF_G0..=R_AARCH64_AUTH_GOT_ADR_PREL_LO21 => Some(Kind::Address),
        R_AARCH64_AUTH_TLSDESC_ADR_PAGE21..=R_AARCH64_AUTH_TLSDESC_CALL => Some(Kind::Descriptor),
        _ => None,
    }
}

pub const SHT_AARCH64_AUTH_RELR: u32 = 0x7000_0004;
pub const DT_AARCH64_AUTH_RELRSZ: i64 = 0x7000_0011;
pub const DT_AARCH64_AUTH_RELR: i64 = 0x7000_0012;
pub const DT_AARCH64_AUTH_RELRENT: i64 = 0x7000_0013;

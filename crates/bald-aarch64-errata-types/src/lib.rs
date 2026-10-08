//! The Cortex-A53 erratum options and patch records that layout carries,
//! apart from the sequence scans and stub encodings in `bald_aarch64_errata`.
#![no_std]
#![forbid(unsafe_code)]

/// One moved instruction: `site` becomes `b stub`; `stub` receives the
/// instruction and `b site + 4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Patch {
    pub site: u64,
    pub stub: u64,
    /// Erratum 843419's ADR fix first (`--fix-cortex-a53-843419=full|adr`):
    /// an ADRP whose page an ADR reaches becomes that ADR, and nothing moves.
    pub adr: bool,
}

/// Which errata a link works around.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Errata {
    /// `--fix-cortex-a53-843419`.
    pub a53_843419: bool,
    /// Its `full` and `adr` forms: an ADR where one reaches, as GNU ld does.
    pub a53_843419_adr: bool,
    /// 32-bit ARM's `--fix-cortex-a8` (see `bald_arm_a8`).
    pub cortex_a8: bool,
    /// 32-bit ARM's `--fix-v4bx-interworking`: each marked `bx` branches to
    /// a stub that interworks on an ARMv4 core (see `bald_arm_a8::v4bx`).
    pub v4bx_interworking: bool,
    /// `--fix-cortex-a53-835769`.
    pub a53_835769: bool,
}

impl Errata {
    pub const fn any(self) -> bool {
        self.a53_843419 || self.a53_835769 || self.cortex_a8 || self.v4bx_interworking
    }
}

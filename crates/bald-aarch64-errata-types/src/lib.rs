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
}

/// Which errata a link works around.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Errata {
    /// `--fix-cortex-a53-843419`.
    pub a53_843419: bool,
    /// `--fix-cortex-a53-835769`.
    pub a53_835769: bool,
}

impl Errata {
    pub const fn any(self) -> bool {
        self.a53_843419 || self.a53_835769
    }
}

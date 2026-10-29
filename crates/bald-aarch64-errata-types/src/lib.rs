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
    /// What the stub does; 32-bit ARM has several kinds.
    pub kind: PatchKind,
    /// The index of the output section holding the site and the stub, or
    /// `u32::MAX` for the code section at their address. OVERLAY members
    /// share addresses, so a patch in one is found by its section.
    pub section: u32,
}

/// The kind of a patch's stub.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum PatchKind {
    /// PPC32 protected-data GOT load; holds a global ID until final layout,
    /// then the absolute GOT-slot address in the published patch.
    PpcGot(u32),
    /// AArch64's moved instruction, or 32-bit ARM's Cortex-A8 stub.
    #[default]
    Moved,
    /// 32-bit ARM's `--fix-v4bx-interworking` glue (`bald_arm_a8::write_v4bx`).
    V4bx,
    /// 32-bit ARM's VFP11 veneer (`bald_arm_errata::vfp11`).
    Vfp11,
    /// 32-bit ARM's STM32L4xx veneer (`bald_arm_errata::stm32l4xx`).
    Stm32l4xx,
}

/// `--vfp11-denorm-fix=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vfp11Fix {
    /// GNU ld's default on every architecture.
    #[default]
    None,
    Scalar,
    Vector,
}

/// `--fix-stm32l4xx-629360=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stm32l4xxFix {
    /// GNU ld's default.
    #[default]
    None,
    /// Loads of more than eight words: the option without a value.
    Default,
    /// Every LDM and VLDM.
    All,
}

/// Which errata a link works around.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Errata {
    /// Automatic GNU PPC32 protected-data address stubs.
    pub ppc_got: bool,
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
    /// 32-bit ARM's `--vfp11-denorm-fix`.
    pub vfp11: Vfp11Fix,
    /// 32-bit ARM's `--fix-stm32l4xx-629360`.
    pub stm32l4xx: Stm32l4xxFix,
}

impl Errata {
    pub const fn any(self) -> bool {
        self.a53_843419 || self.a53_835769 || self.arm() || self.ppc_got
    }

    /// Whether any 32-bit ARM stub is asked for.
    pub const fn arm(self) -> bool {
        self.cortex_a8
            || self.v4bx_interworking
            || !matches!(self.vfp11, Vfp11Fix::None)
            || !matches!(self.stm32l4xx, Stm32l4xxFix::None)
    }
}

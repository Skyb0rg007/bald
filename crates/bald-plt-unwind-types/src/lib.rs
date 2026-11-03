//! Cold, allocation-free payload inside the optional boxed PLT CFI plan.
use bald_layout_merge_types::OutputSectionId;

/// Address-dependent choices only grow during layout settlement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hints {
    pub wide: bool,
    pub bias: bool,
}
impl Hints {
    pub const NONE: Self = Self { wide: false, bias: false };
}

#[derive(Clone, Copy)]
pub struct Bias {
    pub index: u8,
}

#[derive(Clone)]
pub struct Plan {
    pub next: Option<Box<Plan>>,
    pub offset: u64,
    pub section: OutputSectionId,
    pub span: u64,
    /// Start of this FDE within its code section.
    pub code_offset: u64,
    pub bytes: [u8; 128],
    pub len: u8,
    pub wide: bool,
    pub x64: bool,
    pub big: bool,
    pub cie: u64,
    pub fde: u8,
    pub phase: u8,
    pub mask: u8,
    pub bias: Option<Bias>,
}

impl Plan {
    /// Generated FDE relative to the frame base, after an optional owned CIE.
    pub fn fde_offset(&self) -> u64 {
        self.offset + u64::from(self.fde)
    }

    pub fn pc_offset(&self) -> usize {
        usize::from(self.fde) + 8
    }

    /// Use final addresses, including script placement, without narrowing a
    /// choice once it has affected output geometry.
    pub fn hints(&self, eh: u64, pc: u64) -> Hints {
        let pc = pc.wrapping_add(self.code_offset);
        let place = eh.wrapping_add(self.offset).wrapping_add(self.pc_offset() as u64);
        Hints {
            wide: self.wide
                || self.x64 && (i32::try_from(pc.wrapping_sub(place) as i64).is_err() || self.span > i32::MAX as u64),
            bias: self.bias.is_some() || pc.wrapping_add(u64::from(self.phase)) & u64::from(self.mask) != 0,
        }
    }
}

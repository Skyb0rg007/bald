//! One cold, allocation-free payload inside the optional boxed PLT CFI plan.
use bald_layout_merge_types::OutputSectionId;

#[derive(Clone, Copy)]
pub struct Bias {
    pub index: u8,
    pub phase: u8,
    pub mask: u8,
}

#[derive(Clone)]
pub struct Plan {
    pub offset: u64,
    pub section: OutputSectionId,
    pub span: u64,
    pub bytes: [u8; 128],
    pub len: u8,
    pub wide: bool,
    pub bias: Option<Bias>,
}

impl Plan {
    /// Generated FDE, after the fixed 24-byte CIE, relative to the frame base.
    pub fn fde_offset(&self) -> u64 {
        self.offset + 24
    }
}

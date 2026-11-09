//! GNU TLSDESC relocation placement and its optional lazy resolver.
use bald_layout_merge_types::OutputSectionId;
#[derive(Clone)]
pub struct Layout {
    pub count: u64,
    pub lazy: Option<Lazy>,
}
#[derive(Clone, Copy)]
pub struct Lazy {
    pub code: OutputSectionId,
    pub code_offset: u64,
    pub got_plt: OutputSectionId,
    pub descriptors: u64,
    pub resolver: u64,
    pub pads: bool,
}
pub const DT_TLSDESC_PLT: i64 = 0x6ffffef6;
pub const DT_TLSDESC_GOT: i64 = 0x6ffffef7;

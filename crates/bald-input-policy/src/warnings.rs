//! Input warning-section interpretation selected once for each object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sections {
    Absent,
    Gnu,
    Lld,
}
impl Sections {
    pub const fn for_input(present: bool, lld: bool) -> Self {
        if !present {
            Self::Absent
        } else if lld {
            Self::Lld
        } else {
            Self::Gnu
        }
    }
}

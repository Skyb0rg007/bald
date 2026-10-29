//! Input positions already normalized by native load-order resolution.
#[derive(Clone, Copy)]
pub struct InputOrder<'a> {
    pub positional: bool,
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
}

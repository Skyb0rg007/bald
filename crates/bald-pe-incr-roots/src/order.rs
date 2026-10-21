//! Logical frontend order is separate from immutable physical owner indices.
use crate::Roots;
use bald_cache_codec::Cursor;
#[derive(Clone, Debug)]
pub struct Order {
    pub root: [u8; 16],
    /// Transient semantic owner indices, restored from the sealed directory.
    pub owners: Option<Box<[u32]>>,
}
impl<'a> Roots<'a> {
    pub fn parse_ordered(c: &mut Cursor<'a>) -> Option<Self> {
        let mut roots = Self::parse(c)?;
        roots.selection_order = Some(Box::new(Order {
            root: c.array()?,
            owners: None,
        }));
        Some(roots)
    }
}

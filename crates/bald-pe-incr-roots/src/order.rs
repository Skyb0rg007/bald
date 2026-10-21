//! Logical frontend order is separate from immutable physical owner indices.
use crate::Roots;
use bald_cache_codec::{Cursor, write_blob};
pub const INLINE_LIMIT: usize = 1024;
#[derive(Clone, Debug)]
pub struct Order {
    pub root: [u8; 16],
    /// Bounded facts committed with the main state; zero root selects this form.
    pub inline: Vec<u8>,
    /// Transient semantic owner indices, restored from the sealed directory.
    pub owners: Option<Box<[u32]>>,
}
impl Order {
    /// The representation is present; consumers still validate its facts.
    #[inline(always)]
    pub fn active(&self) -> bool {
        self.root != [0; 16] || !self.inline.is_empty()
    }

    pub(crate) fn read(c: &mut Cursor<'_>) -> Option<Self> {
        let root = c.array()?;
        let inline = if root == [0; 16] {
            let bytes = c.blob()?;
            if bytes.is_empty() || bytes.len() > INLINE_LIMIT {
                return None;
            }
            bytes.to_vec()
        } else {
            Vec::new()
        };
        Some(Self {
            root,
            inline,
            owners: None,
        })
    }
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.root);
        if self.root == [0; 16] {
            write_blob(out, &self.inline);
        }
    }
}
impl<'a> Roots<'a> {
    pub fn parse_ordered(c: &mut Cursor<'a>) -> Option<Self> {
        let mut roots = Self::parse(c)?;
        roots.selection_order = Some(Box::new(Order::read(c)?));
        Some(roots)
    }
}

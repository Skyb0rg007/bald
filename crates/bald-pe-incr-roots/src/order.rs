//! Logical frontend order is separate from immutable physical owner indices.
use crate::Roots;
use bald_cache_codec::{Cursor, write_blob};
pub const INLINE_LIMIT: usize = 1024;
/// Where the order's facts are. The state stores an inline form as a zero
/// root followed by its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// Bounded facts committed with the main state.
    Inline(Vec<u8>),
    /// The root of a sealed directory.
    Tree([u8; 16]),
}
#[derive(Clone, Debug)]
pub struct Order {
    pub form: Form,
    /// Transient semantic owner indices, restored from the sealed directory.
    pub owners: Option<Box<[u32]>>,
}
impl Order {
    /// The representation is present; consumers still validate its facts.
    #[inline(always)]
    pub fn active(&self) -> bool {
        match &self.form {
            Form::Inline(bytes) => !bytes.is_empty(),
            Form::Tree(root) => *root != [0; 16],
        }
    }

    /// The inline form's facts.
    pub fn inline(&self) -> Option<&[u8]> {
        match &self.form {
            Form::Inline(bytes) => Some(bytes),
            Form::Tree(_) => None,
        }
    }

    pub(crate) fn read(c: &mut Cursor<'_>) -> Option<Self> {
        let root = c.array()?;
        let form = if root == [0; 16] {
            let bytes = c.blob()?;
            if bytes.is_empty() || bytes.len() > INLINE_LIMIT {
                return None;
            }
            Form::Inline(bytes.to_vec())
        } else {
            Form::Tree(root)
        };
        Some(Self { form, owners: None })
    }
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match &self.form {
            Form::Inline(bytes) => {
                out.extend_from_slice(&[0; 16]);
                write_blob(out, bytes);
            }
            Form::Tree(root) => {
                out.extend_from_slice(root);
                // A zero root reads as the inline form.
                if *root == [0; 16] {
                    write_blob(out, &[]);
                }
            }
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

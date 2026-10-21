use bald_input_cache_patch::{FieldTarget, FieldWrite};
/// Ordinary fields retain one allocation-free write; only overlapping fields
/// need a small list of disjoint byte fragments.
pub enum Writes {
    Empty,
    One(FieldWrite),
    Fragments(Vec<FieldWrite>),
}
impl Writes {
    pub(crate) fn with_metadata(self, metadata: Option<(u64, u64)>) -> Self {
        let Some((output_offset, value)) = metadata else {
            return self;
        };
        let write = FieldWrite {
            target: FieldTarget::Section,
            output_offset,
            value,
            width: 8,
        };
        match self {
            Self::Empty => Self::One(write),
            Self::One(old) => Self::Fragments(vec![old, write]),
            Self::Fragments(mut writes) => {
                writes.push(write);
                Self::Fragments(writes)
            }
        }
    }
    pub fn changed(&self) -> bool {
        !matches!(self, Self::Empty)
    }
    pub fn append(self, output: &mut Vec<FieldWrite>) {
        match self {
            Self::Empty => {}
            Self::One(write) => output.push(write),
            Self::Fragments(writes) => output.extend(writes),
        }
    }
    pub(crate) fn fragments(
        offset: u64,
        mask: u8,
        stored: &[u8],
        old: [u8; 8],
        new: [u8; 8],
    ) -> Option<Self> {
        let mut changed = 0u8;
        for i in 0..stored.len() {
            if mask & (1 << i) != 0 {
                if stored[i] != old[i] {
                    return None;
                }
                if new[i] != stored[i] {
                    changed |= 1 << i;
                }
            }
        }
        if changed == 0 {
            return Some(Self::Empty);
        }
        let mut writes = Vec::new();
        let mut i = 0;
        while i < stored.len() {
            if changed & (1 << i) == 0 {
                i += 1;
                continue;
            }
            let start = i;
            while i < stored.len() && changed & (1 << i) != 0 {
                i += 1;
            }
            let mut bytes = [0; 8];
            bytes[..i - start].copy_from_slice(&new[start..i]);
            writes.push(FieldWrite {
                target: FieldTarget::Section,
                output_offset: offset.checked_add(start as u64)?,
                value: u64::from_le_bytes(bytes),
                width: (i - start) as u8,
            });
        }
        Some(Self::Fragments(writes))
    }
}

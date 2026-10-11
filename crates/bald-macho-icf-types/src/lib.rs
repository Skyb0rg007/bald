use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_names::NameId;

pub fn hash(mut x: u64, v: u64) -> u64 {
    x ^= v;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

/// Eight bytes per step: a multiply per byte made hashing clang's
/// candidate functions the slowest part of deduplication.
pub fn hash_bytes(mut x: u64, b: &[u8]) -> u64 {
    let (words, rest) = b.as_chunks::<8>();
    for word in words {
        x = hash(x, u64::from_le_bytes(*word));
    }
    for &c in rest {
        x = hash(x, c as u64);
    }
    hash(x, b.len() as u64)
}
/// What a relocation points at, as an identity comparable across objects.
pub enum RefinementTarget {
    Candidate(usize, u64),
    Local(InputSectionId, u64),
    Name(NameId),
    /// Exact scalar metadata, such as a compact-unwind encoding and length.
    Constant(u64),
    /// Borrowed metadata bytes and relocation shape in this object's section.
    Bytes(InputSectionId),
    Missing,
}

pub struct Candidates {
    pub atoms: Vec<AtomId>,
    pub prepared: Vec<(u64, Vec<RefinementTarget>)>,
}

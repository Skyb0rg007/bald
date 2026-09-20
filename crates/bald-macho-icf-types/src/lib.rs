use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_names::NameId;

pub fn hash(mut x: u64, v: u64) -> u64 {
    x ^= v;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

pub fn hash_bytes(mut x: u64, b: &[u8]) -> u64 {
    for &c in b {
        x = hash(x, c as u64);
    }
    x
}
/// What a relocation points at, as an identity comparable across objects.
pub enum RefinementTarget {
    Candidate(usize, u64),
    Local(InputSectionId, u64),
    Name(NameId),
    Missing,
}

pub struct Candidates {
    pub atoms: Vec<AtomId>,
    pub prepared: Vec<(u64, Vec<RefinementTarget>)>,
}

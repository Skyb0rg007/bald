//! Helpers shared by this binary's modules.

pub(crate) fn word(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len].iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b))
}

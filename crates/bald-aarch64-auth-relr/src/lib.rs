//! Cold authenticated-RELR planning state. Ordinary links do not allocate it.
use bald_layout_merge_types::OutputSectionId;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Hints {
    pub bytes: u64,
    pub packed: u64,
}

/// Created only when authenticated relocations and RELR packing are requested.
/// The first pass leaves every relocation in RELA. Address settlement then
/// supplies exact packing hints, including the signed 32-bit addend restriction.
#[derive(Clone, Default)]
pub struct State {
    pub section: Option<OutputSectionId>,
    pub packed: u64,
    pub words: Option<Vec<u64>>,
}

/// Authenticated RELR reserves the upper 32 bits of a place for its schema.
/// Even places can be encoded individually; bitmap steps remain eight bytes.
pub fn packable(address: u64, value: u64) -> bool {
    address & 1 == 0 && i32::try_from(value as i64).is_ok()
}

#[cfg(test)]
mod tests {
    use super::packable;

    #[test]
    fn signing_schema_limits_and_even_places() {
        for value in [0, i32::MAX as u64, i32::MIN as i64 as u64, u64::MAX] {
            assert!(packable(2, value));
            assert!(!packable(3, value));
        }
        for value in [i32::MAX as u64 + 1, (i32::MIN as i64 - 1) as u64, 1 << 32] {
            assert!(!packable(8, value));
        }
    }
}

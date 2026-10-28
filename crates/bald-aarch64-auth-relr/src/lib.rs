//! Cold authenticated-RELR planning state. Ordinary links do not allocate it.
use bald_layout_merge_types::OutputSectionId;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Hints {
    pub bytes: u64,
    pub packed: u64,
    /// Once a layout change invalidates packing, retain RELA for this link.
    pub fallback: bool,
}

/// Created only when authenticated relocations and RELR packing are requested.
/// The first pass leaves every relocation in RELA. Address settlement then
/// supplies exact packing hints, including the signed 32-bit addend restriction.
#[derive(Clone, Default)]
pub struct State {
    pub section: Option<OutputSectionId>,
    pub packed: u64,
    /// Once a layout change invalidates packing, retain RELA for this link.
    pub fallback: bool,
    pub words: Option<Vec<u64>>,
}

impl State {
    /// A shrinking partition can oscillate as removing RELA records moves its
    /// own targets. Fall back permanently and drop the compressed table.
    pub fn next_hints(&self, available: u64, required: u64, packed: u64) -> (Hints, bool) {
        let fallback = self.fallback || packed < self.packed;
        let hints = Hints {
            bytes: if fallback { 0 } else { available.max(required) },
            packed: if fallback { 0 } else { packed },
            fallback,
        };
        let fits =
            hints.packed == self.packed && hints.fallback == self.fallback && required <= available;
        (hints, fits)
    }
}

/// Authenticated RELR reserves the upper 32 bits of a place for its schema.
/// Even places can be encoded individually; bitmap steps remain eight bytes.
pub fn packable(address: u64, value: u64) -> bool {
    address & 1 == 0 && i32::try_from(value as i64).is_ok()
}

#[cfg(test)]
mod tests {
    use super::{State, packable};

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
    #[test]
    fn shrinking_partition_keeps_a_permanent_rela_fallback_without_an_empty_table() {
        let (first, fits) = State::default().next_hints(0, 8, 1);
        assert!(!fits);
        assert_eq!((first.bytes, first.packed, first.fallback), (8, 1, false));
        let packed = State {
            packed: 1,
            ..State::default()
        };
        let (fallback, fits) = packed.next_hints(8, 0, 0);
        assert!(!fits);
        assert_eq!(
            (fallback.bytes, fallback.packed, fallback.fallback),
            (0, 0, true)
        );
        let state = State {
            fallback: true,
            ..State::default()
        };
        let (settled, fits) = state.next_hints(0, 0, 0);
        assert!(fits);
        assert_eq!(settled, fallback);
        let (still_fallback, _) = state.next_hints(0, 8, 1);
        assert_eq!(still_fallback, fallback);
    }
}

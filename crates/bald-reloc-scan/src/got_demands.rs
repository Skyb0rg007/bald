//! Dense ordinary GOT demands need bits instead of a second hash table.
use bald_got_types::{GotEntry, GotTarget};

pub(super) fn dense_addresses(items: &mut Vec<GotEntry>) -> bool {
    let (mut first, mut last) = (usize::MAX, 0usize);
    for entry in items.iter() {
        let GotEntry::Addr(GotTarget::Global(global)) = entry else {
            return false;
        };
        first = first.min(global.index());
        last = last.max(global.index());
    }
    let Some(span) = last.checked_sub(first).and_then(|n| n.checked_add(1)) else {
        return false;
    };
    // Bound allocation by demand count, never by a sparse global namespace.
    if span > items.len().saturating_mul(4) {
        return false;
    }
    let mut seen = vec![0u64; span.div_ceil(64)];
    items.retain(|entry| {
        let GotEntry::Addr(GotTarget::Global(global)) = entry else {
            unreachable!("the complete demand stream was classified above");
        };
        let bit = global.index() - first;
        let mask = 1u64 << (bit % 64);
        let word = &mut seen[bit / 64];
        let fresh = *word & mask == 0;
        *word |= mask;
        fresh
    });
    true
}

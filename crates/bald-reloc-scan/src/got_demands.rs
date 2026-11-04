//! Dense address and initial-exec GOT demands need bits instead of hashing.
use bald_got_types::{GotEntry, GotTarget};
pub(super) fn dense_addresses(items: &mut Vec<GotEntry>) -> bool {
    let complete = if let Some(GotEntry::Addr(GotTarget::Local(file, _))) = items.first().copied() {
        classified(items, |entry| {
            let GotEntry::Addr(GotTarget::Local(owner, symbol)) = entry else { return None };
            (owner == file).then_some(symbol.index())
        })
    } else if matches!(items.first(), Some(GotEntry::TpOff(GotTarget::Global(_)))) {
        classified(items, |entry| {
            let GotEntry::TpOff(GotTarget::Global(global)) = entry else { return None };
            Some(global.index())
        })
    } else {
        classified(items, |entry| {
            let GotEntry::Addr(GotTarget::Global(global)) = entry else { return None };
            Some(global.index())
        })
    };
    // Prefix compaction can cross the caller's small-vector hash threshold.
    if !complete && items.len() <= 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        items.retain(|entry| seen.insert(*entry));
        return true;
    }
    complete
}
/// Adjacent repeats may be removed before a late mismatch: the caller's hash
/// fallback still sees every distinct key in its original first-use order.
#[inline]
fn classified(items: &mut Vec<GotEntry>, index: impl Fn(GotEntry) -> Option<usize>) -> bool {
    let length = items.len();
    let (mut first, mut last, mut previous, mut written) = (usize::MAX, 0usize, 0usize, 0usize);
    let mut monotone = true;
    for read in 0..length {
        let entry = items[read];
        let Some(symbol) = index(entry) else {
            items.copy_within(read.., written);
            items.truncate(written + length - read);
            return false;
        };
        monotone &= symbol >= last;
        first = first.min(symbol);
        last = last.max(symbol);
        if written == 0 || symbol != previous {
            items[written] = entry;
            written += 1;
        }
        previous = symbol;
    }
    items.truncate(written);
    if monotone {
        return true;
    }
    let Some(span) = last.checked_sub(first).and_then(|n| n.checked_add(1)) else { return false };
    // Bound allocation by the original demand count, never a sparse namespace.
    if span > length.saturating_mul(4) {
        return false;
    }
    let mut seen = vec![0u64; span.div_ceil(64)];
    items.retain(|entry| {
        let bit = index(*entry).expect("classified address stream") - first;
        let word = &mut seen[bit / 64];
        let mask = 1u64 << (bit % 64);
        let fresh = *word & mask == 0;
        *word |= mask;
        fresh
    });
    true
}
#[cfg(test)]
mod tests {
    use super::dense_addresses;
    use bald_got_types::{GotEntry, GotTarget};
    use bald_input_types::GlobalId;
    fn tp(index: u32) -> GotEntry {
        GotEntry::TpOff(GotTarget::Global(GlobalId::from_u32(index)))
    }
    #[test]
    fn tls_demands_keep_first_reference_order_with_repeats() {
        let mut entries = vec![tp(4), tp(4), tp(2), tp(7), tp(2), tp(4), tp(3)];
        assert!(dense_addresses(&mut entries));
        assert!(entries == [tp(4), tp(2), tp(7), tp(3)]);
        let mut sorted = vec![tp(1), tp(1), tp(3), tp(3), tp(10000)];
        assert!(dense_addresses(&mut sorted));
        assert!(sorted == [tp(1), tp(3), tp(10000)]);
    }

    #[test]
    fn mixed_slot_kinds_keep_distinct_tls_and_address_demands() {
        let addr = GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(4)));
        let mut entries = vec![tp(4), tp(4), addr, tp(4)];
        assert!(dense_addresses(&mut entries));
        assert!(entries == [tp(4), addr]);
    }
}

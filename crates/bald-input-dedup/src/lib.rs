//! Eliminate redundant lazy-member candidates while preserving input order.

use bald_input_types::RawInput;
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::Ordering;

/// Return the removed object-byte volume for the expansion's routing census.
/// Small links avoid building a table; zero denotes an unavailable census.
#[inline]
pub fn repeated_members(units: &mut Vec<RawInput<'_>>, object_bytes: u64) -> u64 {
    if object_bytes < 256 << 20 {
        return 0;
    }
    dedup_members(units)
}

#[inline(never)]
fn dedup_members(units: &mut Vec<RawInput<'_>>) -> u64 {
    let capacity = units.len();
    let mut seen = FxHashMap::default();
    let mut removed = 0u64;
    units.retain(|unit| {
        let RawInput::Member(member) = unit else {
            // Eager/whole-archive objects and LTO claims remain distinct.
            return true;
        };
        if seen.is_empty() {
            seen.reserve(capacity);
        }
        // Shared mappings make repeated reads of the same immutable member
        // use the same byte range. Its first occurrence already supplies all
        // definitions to global archive extraction, including later fixpoint
        // rounds. Retain that first occurrence at its original position.
        // Different display names can carry different archive provenance, so
        // retain aliases conservatively even when their byte ranges match.
        // The kept copy is read again where the repeat was (GNU ld scans
        // the archive again there), which can still upgrade a common.
        let key = (member.data.as_ptr() as usize, member.data.len());
        match seen.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(*member);
                true
            }
            Entry::Occupied(entry) if entry.get().name == member.name => {
                let read_until = member.read_until.load(Ordering::Relaxed);
                entry
                    .get()
                    .read_until
                    .fetch_max(read_until, Ordering::Relaxed);
                removed = removed.saturating_add(member.data.len() as u64);
                false
            }
            Entry::Occupied(_) => true,
        }
    });
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_types::{LtoUnit, MemberUnit};

    #[test]
    fn keeps_first_occurrence_aliases_distinct_ranges_and_lto_claims() {
        let first_bytes = Box::new([1u8, 2, 3]);
        let other_bytes = Box::new([1u8, 2, 3]);
        let first = MemberUnit {
            has_deplibs: false,
            name: "a(member)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: first_bytes.as_slice(),
            syms: &[],
            meta: &[],
        };
        let repeated_name = String::from("a(member)");
        let repeated = MemberUnit {
            has_deplibs: false,
            name: &repeated_name,
            archive_name_len: 0,
            rank: 0,
            read_until: 7.into(),
            data: first_bytes.as_slice(),
            syms: &[],
            meta: &[],
        };
        let alias = MemberUnit {
            has_deplibs: false,
            name: "alias(member)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: first_bytes.as_slice(),
            syms: &[],
            meta: &[],
        };
        let different = MemberUnit {
            has_deplibs: false,
            name: "a(member)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: other_bytes.as_slice(),
            syms: &[],
            meta: &[],
        };
        let lto = LtoUnit {
            name: "a(member)",
            archive_name_len: 0,
            rank: 0,
            data: first_bytes.as_slice(),
            syms: None,
            meta: &[],
            lazy: true,
        };
        let mut units = vec![
            RawInput::Member(&first),
            RawInput::Member(&repeated),
            RawInput::Member(&alias),
            RawInput::Member(&different),
            RawInput::Lto(&lto),
            RawInput::Lto(&lto),
            RawInput::Member(&repeated),
        ];
        assert_eq!(repeated_members(&mut units, 256 << 20), 6);
        assert_eq!(units.len(), 5);
        assert!(matches!(&units[0], RawInput::Member(m) if std::ptr::eq(*m, &first)));
        // The kept copy is read again where its repeat was.
        assert_eq!(first.read_until.load(Ordering::Relaxed), 7);
        assert!(matches!(&units[1], RawInput::Member(m) if std::ptr::eq(*m, &alias)));
        assert!(matches!(&units[2], RawInput::Member(m) if std::ptr::eq(*m, &different)));
        assert!(matches!(&units[3], RawInput::Lto(m) if std::ptr::eq(*m, &lto)));
        assert!(matches!(&units[4], RawInput::Lto(m) if std::ptr::eq(*m, &lto)));
    }

    #[test]
    fn leaves_small_or_unpriced_links_alone() {
        let data = [1u8, 2];
        let member = MemberUnit {
            has_deplibs: false,
            name: "a(member)",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &data,
            syms: &[],
            meta: &[],
        };
        for bytes in [0, (256 << 20) - 1] {
            let mut units = vec![RawInput::Member(&member), RawInput::Member(&member)];
            assert_eq!(repeated_members(&mut units, bytes), 0);
            assert_eq!(units.len(), 2);
        }
    }
}

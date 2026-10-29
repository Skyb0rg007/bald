//! Eliminate redundant lazy-member candidates while preserving input order.

use bald_input_types::RawInput;
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::Ordering;

/// Only the first LLD SONAME provides symbols. Any non-as-needed occurrence
/// still makes that canonical input required by the output's loader scope.
pub fn duplicate_dsos(units: &mut [RawInput<'_>], lld: bool) -> Vec<usize> {
    let mut seen = FxHashMap::default();
    let mut duplicates = Vec::new();
    let mut forced = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        if let RawInput::Dso(dso) = unit {
            if let Some(&first) = seen.get(dso.soname.as_slice()) {
                duplicates.push(index);
                if lld && !dso.as_needed {
                    forced.push(first);
                }
            } else if lld || !dso.as_needed {
                seen.insert(dso.soname.as_slice(), index);
            }
        }
    }
    drop(seen);
    force_needed(units, forced);
    duplicates
}

fn force_needed(units: &mut [RawInput<'_>], forced: Vec<usize>) {
    for index in forced {
        if let RawInput::Dso(dso) = &mut units[index] {
            dso.as_needed = false;
        }
    }
}

/// Remove input identities while mapping every boundary, even unsorted ones.
pub fn remove_indices(units: &mut Vec<RawInput<'_>>, positions: &mut [u32], removed: &[usize]) {
    if removed.is_empty() {
        return;
    }
    for position in positions {
        *position -= removed.partition_point(|&at| at < *position as usize) as u32;
    }
    let mut index = 0;
    let mut next = 0;
    units.retain(|_| {
        let keep = removed.get(next) != Some(&index);
        next += usize::from(!keep);
        index += 1;
        keep
    });
}

/// LTO and dependency discovery retain the earlier DSO's symbol identity,
/// promoting its loader demand when the later occurrence is non-as-needed.
pub fn without_preceding_dsos<'a>(
    mut units: Vec<RawInput<'a>>,
    preceding: &mut [RawInput<'_>],
    lld: bool,
) -> Vec<RawInput<'a>> {
    let seen: FxHashMap<_, _> = preceding
        .iter()
        .enumerate()
        .filter_map(|(index, unit)| match unit {
            RawInput::Dso(dso) if lld || !dso.as_needed => Some((dso.soname.as_slice(), index)),
            RawInput::Object(_) | RawInput::Member(_) | RawInput::Lto(_) | RawInput::Dso(_) => None,
        })
        .collect();
    let mut forced = Vec::new();
    if !seen.is_empty() {
        units.retain(|unit| {
            let RawInput::Dso(dso) = unit else {
                return true;
            };
            let Some(&first) = seen.get(dso.soname.as_slice()) else {
                return true;
            };
            if lld && !dso.as_needed {
                forced.push(first);
            }
            false
        });
    }
    drop(seen);
    force_needed(preceding, forced);
    units
}

/// Return the removed object-byte volume for the expansion's routing census.
/// Small links avoid building a table; zero denotes an unavailable census.
#[inline]
pub fn repeated_members(units: &mut Vec<RawInput<'_>>, object_bytes: u64) -> u64 {
    if object_bytes < 256 << 20 {
        return 0;
    }
    dedup_members(units, &mut [])
}
pub fn repeated_members_positioned(
    units: &mut Vec<RawInput<'_>>,
    object_bytes: u64,
    positions: &mut [u32],
) -> u64 {
    if object_bytes < 256 << 20 {
        return 0;
    }
    if !positions.is_sorted() {
        let mut order: Vec<_> = positions.iter().copied().enumerate().collect();
        order.sort_unstable_by_key(|&(_, position)| position);
        let mut sorted: Vec<_> = order.iter().map(|&(_, position)| position).collect();
        let removed = dedup_members(units, &mut sorted);
        for ((index, _), position) in order.into_iter().zip(sorted) {
            positions[index] = position;
        }
        return removed;
    }
    dedup_members(units, positions)
}

#[inline(never)]
fn dedup_members(units: &mut Vec<RawInput<'_>>, positions: &mut [u32]) -> u64 {
    let capacity = units.len();
    let mut seen = FxHashMap::default();
    let mut removed = 0u64;
    let mut at = 0u32;
    let mut kept = 0u32;
    let mut next = 0;
    units.retain(|unit| {
        while next < positions.len() && positions[next] <= at {
            positions[next] = kept;
            next += 1;
        }
        at += 1;
        kept += 1;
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
                if member.grouped.load(Ordering::Relaxed) {
                    entry.get().grouped.store(true, Ordering::Relaxed);
                }
                let read_until = member.read_until.load(Ordering::Relaxed);
                entry
                    .get()
                    .read_until
                    .fetch_max(read_until, Ordering::Relaxed);
                removed = removed.saturating_add(member.data.len() as u64);
                kept -= 1;
                false
            }
            Entry::Occupied(_) => true,
        }
    });
    positions[next..].fill(kept);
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
            grouped: false.into(),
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
            grouped: true.into(),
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
            grouped: false.into(),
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
            grouped: false.into(),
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
            grouped: false.into(),
            archive_offset: None,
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
        let mut positions = [0, 1, 2, 3, 4, 5, 6, 7, 7];
        assert_eq!(
            repeated_members_positioned(&mut units, 256 << 20, &mut positions),
            6
        );
        assert_eq!(positions, [0, 1, 1, 2, 3, 4, 5, 5, 5]);
        assert_eq!(units.len(), 5);
        assert!(matches!(&units[0], RawInput::Member(m) if std::ptr::eq(*m, &first)));
        // The kept copy is read again where its repeat was.
        assert_eq!(first.read_until.load(Ordering::Relaxed), 7);
        assert!(first.grouped.load(Ordering::Relaxed));
        assert!(matches!(&units[1], RawInput::Member(m) if std::ptr::eq(*m, &alias)));
        assert!(matches!(&units[2], RawInput::Member(m) if std::ptr::eq(*m, &different)));
        assert!(matches!(&units[3], RawInput::Lto(m) if std::ptr::eq(*m, &lto)));
        assert!(matches!(&units[4], RawInput::Lto(m) if std::ptr::eq(*m, &lto)));
    }

    #[test]
    fn leaves_small_or_unpriced_links_alone() {
        let data = [1u8, 2];
        let member = MemberUnit {
            grouped: false.into(),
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

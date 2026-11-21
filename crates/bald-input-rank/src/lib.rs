//! Each input's place in GNU ld's archive scan (`Origin::rank`), which
//! decides whether an archive is read again after an input.

use bald_args_common::Input;
use bald_input_storage::LinkStorage;
use bald_input_types::{LtoUnit, MemberUnit, ObjectFile, RawInput};
use std::sync::atomic::Ordering;

/// The ranks between two inputs outside a group, which an input script's
/// entries take in turn. A script with more moves the inputs after it
/// along (`Renumber`).
const RANK_STEP: u32 = 1 << 10;

/// Each input's rank: the next multiple of `RANK_STEP` after `base`, or its
/// group's. Ranks stay even; odd ones are left for the inputs between two
/// (a shared library), and zero means unknown.
pub fn scan_ranks(inputs: &[Input<'_>], base: u32) -> Vec<u32> {
    let mut rank = base;
    let mut group = 0;
    inputs
        .iter()
        .map(|input| {
            if input.group == 0 || input.group != group {
                rank += RANK_STEP;
            }
            group = input.group;
            rank
        })
        .collect()
}

/// The base for inputs read after `preceding` (a plugin's or `.deplibs`
/// libraries): past every command-line rank and every one of theirs.
pub fn rank_after(preceding: &[RawInput<'_>]) -> u32 {
    // MAX - 1 is the synthetic PPC64 save/restore member's trailing rank,
    // which stays after libraries added later rather than consuming scan space.
    preceding.iter().map(unit_rank).filter(|&rank| rank != u32::MAX - 1).fold(1 << 31, u32::max)
}

/// A unit's rank, as `Origin::rank`.
pub(crate) fn unit_rank(unit: &RawInput<'_>) -> u32 {
    match unit {
        RawInput::Object(object) => object.origin.rank(),
        RawInput::Lto(unit) => unit.rank,
        RawInput::Member(unit) => unit.rank,
        RawInput::Dso(dso) => dso.rank,
    }
}

/// Moves inputs after a script whose entries took ranks past theirs.
#[derive(Default)]
pub struct Renumber {
    shift: u32,
    next: u32,
    previous: Option<u32>,
}

impl Renumber {
    /// Preserve original scan coordinates when parsing preassigned a proven
    /// lower-bound shift. Only the remaining shift requires metadata copies.
    pub fn place_prepared(&mut self, rank: u32, last: u32, bias: u32) -> Option<u32> {
        self.place(rank, last.checked_sub(bias)?)?.checked_sub(bias)
    }
    /// How much later the next input, at `rank`, comes; `last` is the last
    /// rank its script entries took (zero for any other input). `None` when
    /// ranks run out.
    pub fn place(&mut self, rank: u32, last: u32) -> Option<u32> {
        if self.previous != Some(rank) {
            self.previous = Some(rank);
            self.shift = self.shift.max(self.next.saturating_sub(rank));
        }
        let last = rank.max(last).checked_add(self.shift)?;
        self.next = last.checked_add(2)?;
        Some(self.shift)
    }
}

/// `unit` with its rank, if known, `shift` later: a copy, as units are
/// shared. `None` when ranks run out.
#[cold]
pub fn shifted<'link>(storage: &'link LinkStorage, unit: RawInput<'link>, shift: u32) -> Option<RawInput<'link>> {
    let rank = unit_rank(&unit);
    if rank == 0 {
        return Some(unit);
    }
    let rank = rank.checked_add(shift)?;
    Some(storage.with_arena(|arena| match unit {
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        RawInput::Object(object) => RawInput::Object(unsafe {
            arena.boxed_borrowed(ObjectFile { origin: object.origin.with_rank(rank), ..*object })
        }),
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        RawInput::Lto(unit) => RawInput::Lto(unsafe {
            arena.boxed_borrowed(LtoUnit {
                grouped: unit.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                rank,
                read_until: unit.read_until.saturating_add(shift),
                ..*unit
            })
        }),
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        RawInput::Member(unit) => RawInput::Member(unsafe {
            arena.boxed_borrowed(MemberUnit {
                grouped: unit.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                rank,
                read_until: unit.read_until.load(Ordering::Relaxed).saturating_add(shift).into(),
                ..*unit
            })
        }),
        RawInput::Dso(mut dso) => {
            dso.rank = rank;
            RawInput::Dso(dso)
        }
    }))
}

/// GNU places output for a claimed archive member after the preceding
/// plain input, before native members already extracted from intervening archives.
pub fn plugin_insertion(kept: &[RawInput<'_>], at: usize, claimed_member: bool) -> usize {
    if !claimed_member {
        return at;
    }
    kept[..at]
        .iter()
        .rposition(|unit| match unit {
            RawInput::Object(object) => object.origin.archive_name_len() == 0,
            RawInput::Lto(unit) => !unit.lazy && unit.archive_name_len == 0,
            RawInput::Member(_) => false,
            RawInput::Dso(_) => true,
        })
        .map_or(0, |index| index + 1)
}

/// GNU ld scans again, once a linker plugin has added files, every archive
/// after where they go (`kept[generated_at]`, or just after the last object
/// before the first claimed file if that is an archive member), so a
/// common read after such an archive still takes a member's definition.
pub fn rescan_after_plugin(kept: &[RawInput<'_>], generated_at: usize, claimed_member: bool) {
    let from = plugin_insertion(kept, generated_at, claimed_member);
    for unit in &kept[from..] {
        if let RawInput::Member(member) = unit
            && member.archive_name_len != 0
        {
            member.read_until.store(u32::MAX, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Renumber;

    #[test]
    fn synthetic_trailing_members_leave_room_for_later_libraries() {
        let synthetic = bald_input_types::MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "synthetic",
            archive_name_len: 0,
            rank: u32::MAX - 1,
            read_until: 0.into(),
            data: &[],
            syms: &[],
            meta: &[],
        };
        let ordinary = bald_input_types::MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "ordinary",
            archive_name_len: 1,
            rank: (1 << 31) + 2048,
            read_until: 0.into(),
            data: &[],
            syms: &[],
            meta: &[],
        };
        let units = [bald_input_types::RawInput::Member(&synthetic), bald_input_types::RawInput::Member(&ordinary)];
        assert_eq!(super::rank_after(&units), ordinary.rank);
    }

    #[test]
    fn prepared_deferred_entries_retain_exact_original_rank_history() {
        for prefix in [vec![(2048, 0)], vec![(1024, 5000), (3072, 0)], vec![(2048, 4000), (4096, 0)]] {
            let mut original = Renumber::default();
            let mut prepared = Renumber::default();
            for &(rank, last) in &prefix {
                assert_eq!(original.place(rank, last), prepared.place(rank, last));
            }
            let floor = prefix.last().unwrap().0 + 2;
            for (rank, last) in [(1024, 3024), (1024, 1024), (2048, 2050)] {
                let bias = if rank + 2 < floor { floor - rank } else { 0 };
                let expected = original.place(rank, last).unwrap();
                let remaining = prepared.place_prepared(rank, last + bias, bias).unwrap();
                assert_eq!(remaining + bias, expected);
            }
        }
    }

    #[test]
    fn inputs_after_a_long_script_move_past_its_entries() {
        let mut renumber = Renumber::default();
        // A short script, then a long one, a group of two, and an input.
        let places = [(1024, 1030), (2048, 4000), (3072, 0), (3072, 0), (4096, 0)];
        let shifts: Vec<_> = (places.iter()).map(|&(rank, last)| renumber.place(rank, last)).collect();
        assert_eq!(shifts, [Some(0), Some(0), Some(930), Some(930), Some(930)]);
        assert_eq!(Renumber::default().place(u32::MAX, 0), None);
    }
}

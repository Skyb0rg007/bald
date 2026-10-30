//! Positional DSO visits, including the rescan at an archive group's end.
use bald_dynamic::SharedObject;
use bald_input_types::{DsoId, FileRef};
use rustc_hash::FxHashMap;

/// A real input position or the boundary after all inputs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputBoundary {
    At(usize),
    End,
}

pub enum Event {
    Begin,
    Library(usize),
    /// Consume the group's remaining regular inputs before reconsidering DSOs.
    Advance(InputBoundary),
}

/// The callback returns retained dependencies and a DSO-undefined generation. A rescan ends
/// once no library joins that monotonically growing set. Ordinary links do
/// no group planning when no as-needed DSO shares an input rank.
pub fn walk(
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    positions: (&[usize], &[usize]),
    positional: bool,
    rescan: impl Fn(u32) -> bool,
    mut visit: impl FnMut(Event) -> (usize, usize),
) {
    let grouped = positional && dsos.iter().any(|dso| dso.as_needed && dso.grouped);
    if !grouped {
        for index in 0..dsos.len() {
            visit(Event::Library(index));
        }
        return;
    }
    let (file_positions, dso_positions) = positions;
    let mut ends = FxHashMap::<u32, usize>::default();
    for (file, &position) in files.iter().zip(file_positions) {
        ends.entry(file.origin.rank())
            .and_modify(|end| *end = (*end).max(position))
            .or_insert(position);
    }
    for (dso, &position) in dsos.iter().zip(dso_positions) {
        ends.entry(dso.rank)
            .and_modify(|end| *end = (*end).max(position))
            .or_insert(position);
    }
    let mut first = 0;
    while first < dsos.len() {
        let rank = dsos[first].rank;
        let mut end = first + 1;
        if rank != 0 {
            while end < dsos.len() && dsos[end].rank == rank {
                end += 1;
            }
        }
        let (_, generation) = visit(Event::Begin);
        for index in first..end {
            visit(Event::Library(index));
        }
        if dsos[first..end]
            .iter()
            .any(|dso| dso.as_needed && dso.grouped)
            && let Some(&last) = ends.get(&rank)
        {
            let boundary = last
                .checked_add(1)
                .map_or(InputBoundary::End, InputBoundary::At);
            let (mut kept, now_generation) = visit(Event::Advance(boundary));
            if now_generation != generation || rescan(rank) {
                loop {
                    let mut now = kept;
                    for index in first..end {
                        now = visit(Event::Library(index)).0;
                    }
                    if now == kept {
                        break;
                    }
                    kept = now;
                }
            }
        }
        first = end;
    }
}

pub fn identities(dsos: &[SharedObject]) -> Vec<DsoId> {
    // Repeated SONAMEs share one DT_NEEDED identity; a later occurrence may activate an earlier one.
    let mut identity_by_soname = FxHashMap::default();
    dsos.iter()
        .enumerate()
        .map(|(index, dso)| {
            *identity_by_soname
                .entry(dso.soname.as_slice())
                .or_insert(DsoId::from_usize_unchecked(index))
        })
        .collect()
}

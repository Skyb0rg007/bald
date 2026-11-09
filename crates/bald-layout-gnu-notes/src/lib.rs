//! Where GNU ld 2.44 puts allocated note sections when no script replaces
//! its default one.
//!
//! Its default script (`elf.sc`) names two kinds of note:
//! `.note.gnu.build-id` first of all, before `.interp`, and a block
//! (`.note.ABI-tag`, `.note.package`, ...) at the end of the read-only data,
//! after `.eh_frame` and `.gcc_except_table`. Every other allocated note —
//! `.note.gnu.property` among them, since the script spells it
//! `.note.gnu-property` — is an orphan. `ldelf_place_orphan` sends an orphan
//! note after `.interp` (after `.rodata` for a shared library, whose script
//! has no `.interp`), and `lang_insert_orphan` then moves it into the first
//! run of notes already placed: after the last note there at least as
//! aligned as it, or before them all when none is. So with a build ID a
//! glibc program reads `.note.gnu.property` (8), `.note.gnu.build-id` (4)
//! up front and `.note.ABI-tag` in the read-only data; without one the
//! property note joins the ABI tag there.

use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOTE};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// The script's read-only-data note block, in its order (`.note.GNU-stack`
/// is discarded before it is reached).
const SCRIPT_NOTES: [&[u8]; 7] = [
    b".note.build-id",
    b".note.gnu-property",
    b".note.ABI-tag",
    b".note.package",
    b".note.dlopen",
    b".note.netbsd.ident",
    b".note.openbsd.ident",
];

/// Rank of the hand-placed sections (`--section-start`), which stay put.
const HAND_PLACED: u16 = 99;

/// Where a run of notes goes, in address order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Place {
    /// Ahead of everything, where the script names the build ID.
    Front,
    /// After `.interp`: the default place for an orphan note.
    AfterInterp,
    /// After `.rodata`: a shared library's default place for one.
    AfterRodata,
    /// After `.eh_frame` and the rest of the read-only data.
    ReadOnlyEnd,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    BuildId,
    /// Index into [`SCRIPT_NOTES`].
    Script(usize),
    Orphan,
}

#[derive(Clone, Copy, Debug)]
struct Note {
    id: OutputSectionId,
    align: u64,
    kind: Kind,
}

/// Move the allocated notes in `order` to where GNU ld 2.44 puts them.
///
/// Orphans are taken in `order`'s order, except that `.note.gnu.property`
/// comes first: ld merges every input's property note into the first
/// one's, which glibc's start files carry. (GNU ld's `--rosegment -z
/// separate-code`, which keeps orphan notes away from the build ID, is not
/// modelled: bald's `--rosegment` means something else and is the default.)
pub fn place(
    outsecs: &[OutputSection],
    order: &mut Vec<OutputSectionId>,
    shared: bool,
    input_order: impl Iterator<Item = OutputSectionId>,
) {
    let is_note = |s: &OutputSection| {
        s.sh_type == SHT_NOTE
            && !bald_layout_section_init::default_statement(&s.name)
            && s.flags & SHF_ALLOC != 0
            && s.rank != HAND_PLACED
            && s.script_index().is_none()
    };
    if !order.iter().any(|id| is_note(&outsecs[*id])) {
        return;
    }
    let mut notes: Vec<Note> = Vec::new();
    order.retain(|id| {
        let s = &outsecs[*id];
        if !is_note(s) {
            return true;
        }
        let name = s.name.as_ref();
        let kind = if name == b".note.gnu.build-id" {
            Kind::BuildId
        } else if let Some(i) = SCRIPT_NOTES.iter().position(|n| *n == name) {
            Kind::Script(i)
        } else {
            Kind::Orphan
        };
        let note = Note { id: *id, align: s.align, kind };
        if name == b".note.gnu.property" {
            let first_orphan = notes.iter().position(|n| n.kind == Kind::Orphan);
            notes.insert(first_orphan.unwrap_or(notes.len()), note);
        } else {
            notes.push(note);
        }
        false
    });
    let planned = plan(&notes, shared);
    // Only shared orphan notes need input order, including merged string inputs.
    let mut input_ranks = Vec::new();
    if planned.iter().any(|(place, _)| *place == Place::AfterRodata) {
        input_ranks.resize(outsecs.len(), usize::MAX);
        for (rank, id) in input_order.enumerate() {
            input_ranks[id.index()] = input_ranks[id.index()].min(rank);
        }
    }
    let mut runs: Vec<_> = planned
        .into_iter()
        .map(|(place, ids)| {
            let first = ids.iter().map(|id| input_ranks.get(id.index()).copied().unwrap_or(0)).min().unwrap_or(0);
            (position(outsecs, order, place, first, &input_ranks), place, ids)
        })
        .collect();
    // Splice the last place first, so the earlier positions still hold.
    runs.sort_by_key(|(at, place, _)| (*at, *place));
    for (at, _, ids) in runs.into_iter().rev() {
        order.splice(at..at, ids);
    }
}

/// Each place's notes, in order.
fn plan(notes: &[Note], shared: bool) -> Vec<(Place, Vec<OutputSectionId>)> {
    let build_id = notes.iter().find(|n| n.kind == Kind::BuildId);
    let mut script: Vec<&Note> = notes.iter().filter(|n| matches!(n.kind, Kind::Script(_))).collect();
    script.sort_by_key(|n| match n.kind {
        Kind::Script(i) => i,
        Kind::BuildId | Kind::Orphan => 0,
    });
    // The first run of notes the orphans join, and where it is.
    let (mut run, place): (Vec<&Note>, Place) = match build_id {
        Some(b) => (vec![b], Place::Front),
        _ if !script.is_empty() => (std::mem::take(&mut script), Place::ReadOnlyEnd),
        _ if shared => (Vec::new(), Place::AfterRodata),
        _ => (Vec::new(), Place::AfterInterp),
    };
    for orphan in notes.iter().filter(|n| n.kind == Kind::Orphan) {
        let at = match run.iter().rposition(|n| n.align >= orphan.align) {
            Some(i) => i + 1,
            None => 0,
        };
        run.insert(at, orphan);
    }
    let ids = |notes: Vec<&Note>| notes.into_iter().map(|n| n.id).collect();
    let mut runs = vec![(place, ids(run))];
    if !script.is_empty() {
        runs.push((Place::ReadOnlyEnd, ids(script)));
    }
    runs
}

/// Where in the note-free `order` the notes for `place` go.
fn position(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    place: Place,
    first_note: usize,
    input_ranks: &[usize],
) -> usize {
    let read_only = |s: &OutputSection| s.flags & SHF_ALLOC != 0 && s.flags & SHF_WRITE == 0;
    let after_last =
        |pred: &dyn Fn(&OutputSection) -> bool| order.iter().rposition(|id| pred(&outsecs[*id])).map_or(0, |i| i + 1);
    match place {
        Place::Front => 0,
        Place::AfterInterp => after_last(&|s| s.flags & SHF_ALLOC != 0 && s.rank <= 3),
        Place::AfterRodata => {
            let anchor = order
                .iter()
                .position(|id| outsecs[*id].name.as_ref() == b".rodata")
                .map_or_else(|| after_last(&|s| read_only(s) && s.rank < 27), |index| index + 1);
            let previous = order
                .iter()
                .rposition(|id| {
                    let section = &outsecs[*id];
                    input_ranks.get(id.index()).copied().unwrap_or(usize::MAX) < first_note
                        && read_only(section)
                        && section.rank == 27
                        && !bald_layout_section_init::default_statement(&section.name)
                })
                .map_or(0, |index| index + 1);
            anchor.max(previous)
        }
        Place::ReadOnlyEnd => after_last(&|s| read_only(s) && s.rank <= 29),
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Note, Place, plan};
    use bald_layout_merge_types::OutputSectionId;

    fn note(id: usize, align: u64, kind: Kind) -> Note {
        Note { id: OutputSectionId::from_usize_unchecked(id), align, kind }
    }

    fn ids(runs: &[(Place, Vec<OutputSectionId>)]) -> Vec<(Place, Vec<usize>)> {
        let ids = |v: &Vec<OutputSectionId>| v.iter().map(|id| id.index()).collect();
        runs.iter().map(|(p, v)| (*p, ids(v))).collect()
    }

    #[test]
    fn orphans_join_the_build_id_sorted_by_alignment() {
        // property(8), extra4, extra8, build ID(4), ABI tag(4)
        let notes = [
            note(0, 8, Kind::Orphan),
            note(1, 4, Kind::Orphan),
            note(2, 8, Kind::Orphan),
            note(3, 4, Kind::BuildId),
            note(4, 4, Kind::Script(2)),
        ];
        assert_eq!(ids(&plan(&notes, false)), [(Place::Front, vec![0, 2, 3, 1]), (Place::ReadOnlyEnd, vec![4])]);
    }

    #[test]
    fn without_a_build_id_orphans_join_the_read_only_notes() {
        let notes = [
            note(0, 8, Kind::Orphan),
            note(1, 4, Kind::Orphan),
            note(5, 4, Kind::Script(3)),
            note(4, 4, Kind::Script(2)),
        ];
        assert_eq!(ids(&plan(&notes, false)), [(Place::ReadOnlyEnd, vec![0, 4, 5, 1])]);
    }

    #[test]
    fn with_no_note_placed_the_first_orphan_takes_the_default_place() {
        let notes = [note(1, 4, Kind::Orphan), note(0, 8, Kind::Orphan)];
        assert_eq!(ids(&plan(&notes, true)), [(Place::AfterRodata, vec![0, 1])]);
        assert_eq!(ids(&plan(&notes, false)), [(Place::AfterInterp, vec![0, 1])]);
    }
}

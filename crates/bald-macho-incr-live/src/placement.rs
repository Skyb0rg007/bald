//! Placement rules shared by recording and changed-atom allocation.
use bald_macho_core::OutSec;
use bald_macho_incr_state::AtomState;
use bald_macho_input::{MachoObject, MachoSection};

/// The room a placed atom may fill, using the full link's frame slack.
pub fn slot(atom: &MachoSection, frames_slack: u64) -> u64 {
    bald_macho_core::incremental_atom_slot(
        &atom.segname,
        &atom.sectname,
        atom.flags,
        atom.size,
        frames_slack,
    )
}

/// Whether an atom defines an external symbol.
pub fn defines_external(object: &MachoObject, symbols: &[usize]) -> bool {
    symbols.iter().any(|&index| object.symbols[index].is_ext())
}

/// A section's final owned code slot may consume its unused reserve without
/// changing the function's public address. Reserve it before any append so
/// another changed atom cannot take the same bytes. Occupied neighbours are
/// never moved to make room; in particular no unrelocated address is rewritten.
pub fn extend_tails(
    objects: &[MachoObject<'_>],
    keys: &[Vec<u64>],
    live: &[Vec<bool>],
    sections: &[OutSec],
    state: &bald_macho_incr_state::StateView<'_>,
    old: &mut [Vec<AtomState>],
    cursors: &mut [u64],
) {
    for (oi, object) in objects.iter().enumerate() {
        for (ai, atom) in object.sections.iter().enumerate() {
            if !live[oi][ai] || atom.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS == 0 {
                continue;
            }
            let matches: Vec<_> = old[oi]
                .iter()
                .enumerate()
                .filter(|(_, before)| before.key == keys[oi][ai])
                .map(|(i, _)| i)
                .collect();
            let [index] = matches.as_slice() else {
                continue;
            };
            let before = &mut old[oi][*index];
            let out = before.out_sec as usize;
            let Some(section) = sections.get(out) else {
                continue;
            };
            if before.shared
                || before.slot >= atom.size
                || section.segname != atom.segname
                || section.sectname != atom.sectname
                || !before.addr.is_multiple_of(1u64 << atom.align_pow2)
                || before.addr.checked_add(before.slot) != section.addr.checked_add(cursors[out])
            {
                continue;
            }
            let need = slot(atom, bald_macho_core::eh_frame_slack(section.size));
            let Some(end) = before
                .addr
                .checked_add(need)
                .and_then(|v| v.checked_sub(section.addr))
                .filter(|&end| end <= section.size)
            else {
                continue;
            };
            // Even a zero-sized atom at the old cursor owns that address.
            // An unchanged alias there must not become an interior label.
            let boundary = before.addr + before.slot;
            if (0..state.object_count()).any(|index| {
                state
                    .atoms(index)
                    .any(|other| other.out_sec == before.out_sec && other.addr >= boundary)
            }) {
                continue;
            }
            cursors[out] = end;
            before.slot = need;
        }
    }
}

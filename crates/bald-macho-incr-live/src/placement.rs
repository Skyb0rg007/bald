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

/// Preserve merged attributes, checking retained state only when contributions change.
pub fn attributes_preserved(
    objects: &[MachoObject<'_>],
    live: &[Vec<bool>],
    old: &[Vec<AtomState>],
    sections: &[OutSec],
    state: &bald_macho_incr_state::StateView<'_>,
    replaced: &[usize],
) -> bool {
    use rustc_hash::{FxHashMap, FxHashSet};
    const INSTRUCTIONS: u32 =
        bald_macho_types::S_ATTR_PURE_INSTRUCTIONS | bald_macho_types::S_ATTR_SOME_INSTRUCTIONS;
    // These linker-only input hints are consumed by the current liveness pass.
    // They do not affect the loader or the retained output's layout policy.
    const LIVENESS: u32 =
        bald_macho_types::S_ATTR_NO_DEAD_STRIP | bald_macho_types::S_ATTR_LIVE_SUPPORT;
    const OTHER: u32 = !(INSTRUCTIONS | LIVENESS | bald_macho_types::SECTION_TYPE);
    fn summarize(items: impl Iterator<Item = (usize, u32)>) -> FxHashMap<usize, u32> {
        let mut flags: FxHashMap<usize, u32> = FxHashMap::default();
        for (out, attrs) in items {
            *flags.entry(out).or_insert(attrs) |= attrs & INSTRUCTIONS;
        }
        flags
    }
    let output = |atom: &bald_macho_input::MachoSection| {
        sections.iter().position(|section| {
            section.segname == atom.segname && section.sectname == atom.sectname
        })
    };
    let mut affected = FxHashSet::default();
    for oi in 0..old.len().max(objects.len()) {
        let before = summarize(
            old.get(oi)
                .into_iter()
                .flatten()
                .map(|atom| (atom.out_sec as usize, atom.section_attrs & !LIVENESS)),
        );
        let after = summarize(objects.get(oi).zip(live.get(oi)).into_iter().flat_map(
            |(object, live)| {
                object.sections.iter().enumerate().filter_map(|(ai, atom)| {
                    if !live[ai] || crate::match_atoms::skipped(atom) {
                        return None;
                    }
                    Some((
                        output(atom)?,
                        atom.flags & !(bald_macho_types::SECTION_TYPE | LIVENESS),
                    ))
                })
            },
        ));
        for &out in before.keys().chain(after.keys()) {
            if before.get(&out).copied().unwrap_or(0) != after.get(&out).copied().unwrap_or(0) {
                affected.insert(out);
            }
        }
    }
    if affected.is_empty() {
        return true;
    }
    // Adding/removing code can leave the output attributes unchanged because
    // other inputs still contribute them. No unchanged object is reparsed.
    let mut now: FxHashMap<usize, u32> = affected.iter().map(|&out| (out, 0)).collect();
    for (oi, object) in objects.iter().enumerate() {
        for (ai, atom) in object.sections.iter().enumerate() {
            if !live[oi][ai] || crate::match_atoms::skipped(atom) {
                continue;
            }
            let Some(out) = output(atom).filter(|out| affected.contains(out)) else {
                continue;
            };
            if atom.flags & OTHER != sections[out].flags & OTHER {
                return false;
            }
            *now.get_mut(&out).unwrap() |= atom.flags & INSTRUCTIONS;
        }
    }
    let replaced: FxHashSet<_> = replaced.iter().copied().collect();
    for oi in 0..state.object_count() {
        if replaced.contains(&oi) {
            continue;
        }
        for atom in state.atoms(oi) {
            let out = atom.out_sec as usize;
            if let Some(flags) = now.get_mut(&out) {
                if atom.section_attrs & OTHER != sections[out].flags & OTHER {
                    return false;
                }
                *flags |= atom.section_attrs & INSTRUCTIONS;
            }
        }
    }
    now.into_iter()
        .all(|(out, flags)| flags == sections[out].flags & INSTRUCTIONS)
}

/// A stronger section alignment can keep its base only if it already satisfies it.
#[inline]
pub fn raise_alignment(atom: &MachoSection, out: &mut OutSec) -> Result<bool, &'static str> {
    if atom.align_pow2 <= out.align_pow2 {
        return Ok(false);
    }
    let align = 1u64 << atom.align_pow2;
    if !out.addr.is_multiple_of(align)
        || (!out.zerofill && !u64::from(out.offset).is_multiple_of(align))
    {
        return Err("an increased section alignment requires moving its base");
    }
    out.align_pow2 = atom.align_pow2;
    Ok(true)
}

/// Whether a changed object's old atom that no new atom took back lies in a
/// section that keeps no room. Some of those (initializer and terminator
/// pointers, interposing tuples, Objective-C lists) are arrays the runtime
/// walks, so the freed entry would stay in them: a removed constructor's
/// pointer would still run.
pub fn frees_fixed_entry(old: &[Vec<AtomState>], taken: &[Vec<bool>], sections: &[OutSec]) -> bool {
    old.iter().zip(taken).any(|(atoms, taken)| {
        atoms.iter().zip(taken).any(|(atom, &taken)| {
            let out = &sections[atom.out_sec as usize];
            !taken && !bald_macho_core::incremental_section(&out.segname, &out.sectname, out.flags)
        })
    })
}

//! Code a patch frees traps, as the full link's slack does: what a changed
//! object's old function held is zeroed (`udf #0`) before the new atoms and
//! thunks are written over it, so a stale pointer into it faults rather
//! than running old code. Freed data is zeroed likewise, as the full link
//! leaves the room past an atom: a smaller atom written over its old self
//! leaves no stale tail.

use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::FxHashSet;

pub fn fill(
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    state: &StateView<'_>,
    mini: &Mini,
    writes: &[(u64, u64)],
) -> Result<(), String> {
    // Bytes that the new image will overwrite need no clearing first.
    // Subtract exact writes, retaining traps/zeros in every freed tail/gap.
    let covered = bald_macho_incr_image::ranges::Ranges::new(
        &writes
            .iter()
            .map(|&(at, len)| Ok((at, at.checked_add(len).ok_or("a write extent overflows")?)))
            .collect::<Result<Vec<_>, String>>()?,
    );
    // An atom another object's identical code was folded into keeps its
    // bytes unless something new starts there.
    let starts: FxHashSet<u64> = (mini.placed.iter().map(|(_, _, atom)| atom.addr))
        .chain(mini.thunks.iter().map(|thunk| thunk.at))
        .collect();
    // Code, and plain data in the sections whose atoms a patch may move:
    // not literals, which a new copy may share, nor the sections the
    // runtime reads as arrays.
    let cleared = |address: u64| {
        image.sections.iter().any(|section| {
            let kind = section.flags & bald_macho_types::SECTION_TYPE;
            let code = section.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0
                && kind != bald_macho_types::S_SYMBOL_STUBS;
            let data = kind == bald_macho_types::S_REGULAR
                && section.offset != 0
                && section.sectname != "__eh_frame"
                && bald_macho_core::incremental_section(
                    &section.segname,
                    &section.sectname,
                    section.flags,
                );
            (code || data) && (section.addr..section.addr + section.size).contains(&address)
        })
    };
    for object in mini.old.iter().chain(&mini.removed) {
        for atom in state.atoms(*object) {
            if (atom.shared && !starts.contains(&atom.addr)) || !cleared(atom.addr) {
                continue;
            }
            let at = image
                .file_offset(atom.addr)
                .ok_or("a freed atom lies outside the file")?;
            let value = if image.arch == bald_macho_core::Arch::X86_64
                && image.sections.iter().any(|s| {
                    s.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0
                        && (s.addr..s.addr + s.size).contains(&atom.addr)
                }) {
                0xcc
            } else {
                0
            };
            for (from, to) in covered.gaps(
                at,
                at.checked_add(atom.slot).ok_or("an old slot overflows")?,
            ) {
                overlay
                    .fill(from, to - from, value)
                    .ok_or("a freed atom cannot be cleared")?;
            }
        }
    }
    Ok(())
}

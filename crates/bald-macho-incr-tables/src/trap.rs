//! Code a patch frees traps, as the full link's slack does: what a changed
//! object's old function held is zeroed (`udf #0`) before the new atoms and
//! thunks are written over it, so a stale pointer into it faults rather
//! than running old code.

use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::FxHashSet;

pub fn fill(
    image: &OutputImage,
    overlay: &mut Overlay<'_>,
    state: &StateView<'_>,
    mini: &Mini,
) -> Result<(), String> {
    // An atom another object's identical code was folded into keeps its
    // bytes unless something new starts there.
    let starts: FxHashSet<u64> = (mini.placed.iter().map(|(_, _, atom)| atom.addr))
        .chain(mini.thunks.iter().map(|thunk| thunk.at))
        .collect();
    let code = |address: u64| {
        image.sections.iter().any(|section| {
            section.flags & bald_macho::S_ATTR_PURE_INSTRUCTIONS != 0
                && section.flags & bald_macho::SECTION_TYPE != bald_macho::S_SYMBOL_STUBS
                && (section.addr..section.addr + section.size).contains(&address)
        })
    };
    for object in mini.old.iter().chain(&mini.removed) {
        for atom in state.atoms(*object) {
            if (atom.shared && !starts.contains(&atom.addr)) || !code(atom.addr) {
                continue;
            }
            let at = image
                .file_offset(atom.addr)
                .ok_or("a freed atom lies outside the file")?;
            overlay
                .zero(at, atom.slot)
                .ok_or("a freed atom cannot be cleared")?;
        }
    }
    Ok(())
}

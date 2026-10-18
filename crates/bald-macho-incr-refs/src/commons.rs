//! Allocation proofs for tentative definitions live outside placed atoms.
use bald_macho_incr_state::{GlobalState, StateView};
use bald_macho_input::MachoObject;
use rustc_hash::FxHasher;
use std::hash::{Hash, Hasher};

/// Suppressed declarations have no allocation to preserve. A digest is zero
/// when none of this object's common declarations allocate image storage.
pub fn shape(object: &MachoObject<'_>, active: impl Fn(&[u8]) -> bool) -> u64 {
    let mut hash = FxHasher::default();
    let mut found = false;
    for symbol in &object.symbols {
        if !symbol.is_stab() && symbol.is_common() && active(object.sym_name(symbol)) {
            found = true;
            object.sym_name(symbol).hash(&mut hash);
            symbol.n_type.hash(&mut hash);
            symbol.n_desc.hash(&mut hash);
            symbol.n_value.hash(&mut hash);
        }
    }
    if found { hash.finish().max(1) } else { 0 }
}

pub fn retained_shape(state: &StateView<'_>, object: &MachoObject<'_>) -> u64 {
    shape(object, |name| {
        std::str::from_utf8(name)
            .ok()
            .and_then(|name| state.global(name))
            .is_none_or(|global| global.flags & GlobalState::COMMON != 0)
    })
}

/// A common's size, alignment, visibility and existence determine global
/// allocation, rather than any one object's contribution placement.
pub fn check(
    state: &StateView<'_>,
    objects: &[MachoObject<'_>],
    old: &[usize],
    removed: &[usize],
) -> Result<(), String> {
    for (object, &index) in objects.iter().zip(old) {
        let before = if index < state.object_count() {
            state.object_commons(index)
        } else {
            0
        };
        if retained_shape(state, object) != before {
            return Err(format!(
                "{} changes common allocation declarations",
                object.name
            ));
        }
    }
    if removed
        .iter()
        .any(|&index| state.object_commons(index) != 0)
    {
        return Err("an archive lost common allocation declarations".into());
    }
    Ok(())
}

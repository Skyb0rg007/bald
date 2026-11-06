//! Allocation proofs for tentative definitions live outside placed atoms.
use bald_macho_core::Def;
use bald_macho_incr_state::{GlobalState, StateView};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use bald_macho_patch_snapshot::record::IncrementalSource;
use bald_macho_types::Nlist64;
use rustc_hash::FxHasher;
use std::hash::{Hash, Hasher};

/// Suppressed declarations have no allocation to preserve. A digest is zero
/// when none of this object's common declarations allocate image storage.
pub fn shape(object: &MachoObject<'_>, mut active: impl FnMut(&[u8]) -> bool) -> u64 {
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

/// The full link allocates tentative definitions past their section's own
/// atoms (`__DATA,__common`), so a patch's room there starts after them:
/// raise that section's cursor past the storage of `symbol`, if it is one.
pub fn allocated(cursors: &mut [u64], link: &IncrementalSource<'_>, name: NameId, symbol: &Nlist64) {
    let Some(&Def::Common { addr }) = link.globals.get(&name).filter(|_| symbol.is_common()) else {
        return;
    };
    let end = addr.saturating_add(symbol.n_value);
    if let Some((index, section)) = (link.sections.iter().enumerate())
        .find(|(_, section)| section.addr <= addr && end <= section.addr + section.size)
    {
        cursors[index] = cursors[index].max(end - section.addr);
    }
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
        let before = if index < state.object_count() { state.object_commons(index) } else { 0 };
        let mut archive = None;
        let after = shape(object, |name| {
            let global = std::str::from_utf8(name).ok().and_then(|name| state.global(name));
            if let Some(global) = global.as_ref()
                && global.flags & GlobalState::COMMON == 0
                && let Some(definer) = global.definer
                && definer.index() < state.object_count()
            {
                let provider = state.object_name(definer.index());
                if provider.ends_with(')') && provider.contains('(') {
                    archive = Some(global.name);
                }
            }
            global.is_none_or(|global| global.flags & GlobalState::COMMON != 0)
        });
        if let Some(name) = archive {
            return Err(format!("common {name} may change its archive selection"));
        }
        if after != before {
            return Err(format!("{} changes common allocation declarations", object.name));
        }
    }
    if removed.iter().any(|&index| state.object_commons(index) != 0) {
        return Err("an archive lost common allocation declarations".into());
    }
    Ok(())
}

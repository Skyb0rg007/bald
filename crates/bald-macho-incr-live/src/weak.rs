//! Weak definitions in a patch, resolved as the full link resolved them:
//! the first strong copy, else the first weak one, in link order. A copy
//! that loses is not placed, and references reach the winner.

use bald_macho_core::Def;
use bald_macho_incr_state::{Global, GlobalState};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use rustc_hash::{FxHashMap, FxHashSet};

/// How the changed objects' weak definitions resolve.
#[derive(Default)]
pub struct WeakChoice {
    /// Each name's definition: a changed object's copy, or the address of
    /// the copy the image holds.
    pub globals: Vec<(NameId, Def)>,
    /// The names a changed object's weak copy now defines.
    pub chosen: FxHashSet<NameId>,
    /// Those whose chosen copy is hidden, so that the symbol table makes
    /// them local as the full link did.
    pub hidden: FxHashSet<NameId>,
    /// The copies that lose, by (object, atom): no reference reaches them.
    pub dropped: Vec<(usize, usize)>,
}

/// `copies` are each weak name's copies in the changed objects, by (object,
/// symbol); `strong` the names they define strongly; `old` each object's
/// recorded index, its place in link order; `global_of` the image's
/// definition of a name.
pub fn choose_weak<'state>(
    objects: &[MachoObject<'static>],
    copies: FxHashMap<NameId, Vec<(usize, usize)>>,
    strong: &FxHashMap<NameId, Def>,
    old: &[usize],
    global_of: &dyn Fn(NameId) -> Option<Global<'state>>,
) -> Result<WeakChoice, String> {
    let old_set: FxHashSet<u32> = old.iter().map(|&index| index as u32).collect();
    let mut choice = WeakChoice::default();
    for (name, mut copies) in copies {
        copies.sort_by_key(|&(object, symbol)| (old[object], symbol));
        let atom =
            |(object, symbol): (usize, usize)| (object, objects[object].sym_sect[symbol].index());
        let winner = if strong.contains_key(&name) {
            None
        } else {
            match global_of(name) {
                // A copy no changed object holds won, and is in the image.
                Some(global) if !old_set.contains(&global.definer) && global.addr != 0 => {
                    if global.definer == u32::MAX {
                        return Err(format!("{} is weak and linker-made", global.name));
                    }
                    choice
                        .globals
                        .push((name, Def::Common { addr: global.addr }));
                    None
                }
                // A changed object's copy won. Another changed object's
                // copy taking over may instead lose to an unchanged
                // object's copy between them in link order, which the
                // image does not record.
                Some(global)
                    if global.addr != 0
                        && copies
                            .first()
                            .is_some_and(|&(object, _)| old[object] as u32 != global.definer) =>
                {
                    return Err(format!("another copy of weak {} would win", global.name));
                }
                // A changed object's strong copy turned weak: an unchanged
                // object's weak copy, which lost to it and which the image
                // does not record, may come first in link order.
                Some(global) if global.addr != 0 && global.flags & GlobalState::WEAK == 0 => {
                    return Err(format!(
                        "{} is weak now, and an earlier weak copy may win",
                        global.name
                    ));
                }
                _ => copies.first().copied(),
            }
        };
        if let Some((object, symbol)) = winner {
            let defining = &objects[object].symbols[symbol];
            choice.globals.push((
                name,
                Def::Section {
                    obj: bald_macho_ids::ObjectId::from_usize_unchecked(object),
                    sect: objects[object].sym_sect[symbol],
                    value: defining.n_value,
                },
            ));
            choice.chosen.insert(name);
            if defining.is_private_ext() || defining.n_desc & bald_macho::N_WEAK_REF != 0 {
                choice.hidden.insert(name);
            }
        }
        choice.dropped.extend(
            copies
                .into_iter()
                .filter(|&copy| Some(copy) != winner)
                .map(atom),
        );
    }
    Ok(choice)
}

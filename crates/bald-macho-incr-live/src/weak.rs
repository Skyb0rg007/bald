//! Weak definitions in a patch, resolved as the full link resolved them:
//! the first strong copy, else the first weak one, in link order. A copy
//! that loses is not placed, and references reach the winner. A weak name
//! stays visible unless every copy, winning or not, is hidden.

use bald_id::NonMaxU32;
use bald_macho_core::Def;
use bald_macho_incr_state::{Global, GlobalState, StateView};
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

/// The weak copies of a name that the objects a patch leaves alone hold,
/// and whether the name was visible.
#[derive(Clone, Copy, Default)]
pub struct Outside {
    /// The image made the name visible: some copy of it was.
    pub(crate) was_visible: bool,
    /// How many unchanged objects hold a copy, and a visible one.
    pub copies: u32,
    pub(crate) visible: u32,
}

/// Whether a weak copy is hidden: private extern, or auto-hidden.
pub fn hidden_copy(symbol: &bald_macho_types::Nlist64) -> bool {
    symbol.is_private_ext() || symbol.n_desc & bald_macho_types::N_WEAK_REF != 0
}

/// The weak copies `object` holds, as the full link resolves them: by
/// symbol index, and whether the copy is hidden.
pub fn weak_copies<'a>(object: &'a MachoObject<'_>) -> impl Iterator<Item = (usize, bool)> + 'a {
    (object.symbols.iter().enumerate())
        .filter(|(_, symbol)| !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect() && symbol.is_weak_def())
        .map(|(index, symbol)| (index, hidden_copy(symbol)))
}

/// The weak copies the objects a patch replaces held, by global: how many,
/// and how many visible. The rest are the unchanged objects'.
pub struct Copies(FxHashMap<usize, (u32, u32)>);

impl Copies {
    pub fn new(state: &StateView<'_>, replaced: &[usize]) -> Self {
        let mut held: FxHashMap<usize, (u32, u32)> = FxHashMap::default();
        for &index in replaced {
            for (global, hidden) in state.weak_copies(index) {
                let count = held.entry(global).or_default();
                count.0 += 1;
                count.1 += u32::from(!hidden);
            }
        }
        Self(held)
    }

    /// The copies of global `index` the unchanged objects hold.
    pub fn outside(&self, state: &StateView<'_>, index: usize) -> Outside {
        let (copies, visible) = state.weak_copy_counts(index);
        let (gone, gone_visible) = self.0.get(&index).copied().unwrap_or_default();
        Outside {
            was_visible: visible != 0,
            copies: copies.saturating_sub(gone),
            visible: visible.saturating_sub(gone_visible),
        }
    }

    /// A weak name the replaced objects held a copy of, and the changed
    /// ones (`held`) now do not, whose winning copy is an unchanged
    /// object's: its symbol and export are the image's, so its visibility,
    /// which only the copies elsewhere decide now, must not change.
    pub fn dropped_keep_visibility(
        &self,
        state: &StateView<'_>,
        replaced: &FxHashSet<u32>,
        held: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(), String> {
        for &index in self.0.keys() {
            let global = state.global_at(index);
            let rest = self.outside(state, index);
            if global.flags & GlobalState::WEAK != 0
                && global.addr != 0
                && !global.definer.is_some_and(|definer| replaced.contains(&definer.get()))
                && rest.was_visible != (rest.visible != 0)
                && !held(global.name.as_bytes())
            {
                return Err(format!("weak {} changes visibility", global.name));
            }
        }
        Ok(())
    }
}

/// `copies` are each weak name's copies in the changed objects, by (object,
/// symbol); `strong` the names they define strongly; `old` each object's
/// recorded index, its place in link order; `replaced` the recorded
/// objects the patch replaces, changed or gone; `global_of` the image's
/// definition of a name; `outside` the copies of it the rest hold.
#[expect(clippy::too_many_arguments)]
pub fn choose_weak<'state>(
    objects: &[MachoObject<'static>],
    copies: FxHashMap<NameId, Vec<(usize, usize)>>,
    strong: &FxHashMap<NameId, Def>,
    old: &[usize],
    state: &StateView<'_>,
    replaced: &FxHashSet<u32>,
    global_of: &dyn Fn(NameId) -> Option<Global<'state>>,
    outside: &dyn Fn(NameId) -> Outside,
) -> Result<WeakChoice, String> {
    let mut choice = WeakChoice::default();
    // Most patches never need this membership proof. When they do, index
    // each replaced object's unsorted weak-copy rows once, rather than
    // scanning all its copies again for each weak name.
    let mut previous: FxHashMap<usize, FxHashSet<&str>> = FxHashMap::default();
    let mut had_copy = |object: usize, name: &str| {
        object < state.object_count()
            && previous
                .entry(object)
                .or_insert_with(|| state.weak_copies(object).map(|(index, _)| state.global_at(index).name).collect())
                .contains(name)
    };
    for (name, mut copies) in copies {
        copies.sort_by_key(|&(object, symbol)| (old[object], symbol));
        let atom = |(object, symbol): (usize, usize)| (object, objects[object].sym_sect[symbol].index());
        let rest = outside(name);
        let visible =
            rest.visible > 0 || (copies.iter()).any(|&(object, symbol)| !hidden_copy(&objects[object].symbols[symbol]));
        let winner = if strong.contains_key(&name) {
            None
        } else {
            match global_of(name) {
                // New weak copies may prevent archive extraction. A dropped
                // archive definition must be resolved again even for old copies.
                Some(global)
                    if global.definer.is_some_and(|definer| {
                        definer.index() < state.object_count() && !replaced.contains(&definer.get()) && {
                            let provider = state.object_name(definer.index());
                            provider.ends_with(')') && provider.contains('(')
                        }
                    }) && (global.addr == 0 && global.flags & GlobalState::ABSOLUTE == 0
                        || copies.iter().any(|&(object, _)| !had_copy(old[object], global.name))) =>
                {
                    return Err(format!("weak {} may change its archive selection", global.name));
                }
                // A copy no changed object holds won, and is in the image.
                Some(global)
                    if !global.definer.is_some_and(|definer| replaced.contains(&definer.get()))
                        && (global.addr != 0 || global.flags & GlobalState::ABSOLUTE != 0) =>
                {
                    let Some(definer) = global.definer else {
                        return Err(format!("{} is weak and linker-made", global.name));
                    };
                    // A new earlier weak copy can replace this winner. Added
                    // objects have appended state indices, not link-order ranks.
                    // A previously added archive member can acquire a copy later.
                    if global.flags & GlobalState::WEAK != 0
                        && copies.iter().any(|&(object, _)| {
                            old[object] < definer.index()
                                || old[object] >= state.object_count()
                                || (state.object_name(old[object]).contains('(') && !had_copy(old[object], global.name))
                        })
                    {
                        return Err(format!("another copy of weak {} may win", global.name));
                    }
                    // Its symbol and export are the image's, which a patch
                    // leaves be.
                    if global.flags & GlobalState::WEAK != 0 && visible != rest.was_visible {
                        return Err(format!(
                            "weak {} becomes {}",
                            global.name,
                            if visible { "visible" } else { "hidden" }
                        ));
                    }
                    let def = if global.flags & GlobalState::ABSOLUTE != 0 {
                        Def::Absolute { value: global.addr }
                    } else {
                        Def::Common { addr: global.addr }
                    };
                    choice.globals.push((name, def));
                    None
                }
                // A changed object's copy won. Another changed object's
                // copy taking over may instead lose to an unchanged
                // object's copy between them in link order.
                Some(global)
                    if global.addr != 0
                        && rest.copies != 0
                        && copies
                            .first()
                            .is_some_and(|&(object, _)| NonMaxU32::new(old[object] as u32) != global.definer) =>
                {
                    return Err(format!("another copy of weak {} would win", global.name));
                }
                // A changed object's strong copy turned weak: an unchanged
                // object's weak copy, which lost to it, may come first in
                // link order.
                Some(global) if global.addr != 0 && rest.copies != 0 && global.flags & GlobalState::WEAK == 0 => {
                    return Err(format!("{} is weak now, and an earlier weak copy may win", global.name));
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
            if !visible {
                choice.hidden.insert(name);
            }
        }
        choice.dropped.extend(copies.into_iter().filter(|&copy| Some(copy) != winner).map(atom));
    }
    Ok(choice)
}

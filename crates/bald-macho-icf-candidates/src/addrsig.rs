//! `--icf=safe`: which atoms have addresses the program observes, read from
//! clang's `-faddrsig` tables as ld64.lld's `markAddrSigSymbols` reads them.
//!
//! An object's `__DATA,__llvm_addrsig` section holds one `UNSIGNED`
//! relocation per symbol whose address is significant (taken and possibly
//! compared). Every symbol a table names is significant, a global one in
//! every object that defines it. An object without a table (no
//! `-faddrsig`, an assembler, another compiler) makes every symbol it
//! defines or references significant, so nothing it touches is folded.

use bald_macho_ids::{InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use rustc_hash::FxHashSet;

/// The symbols an object's table lists, or None without a usable table. A
/// table relocation not against a symbol cannot be resolved to one, so it
/// makes the table unusable.
fn table(obj: &MachoObject) -> Option<Vec<SymbolId>> {
    let section = obj.sections.iter().find(|section| section.is_addrsig())?;
    section
        .relocs
        .iter()
        .map(|r| {
            let id = SymbolId::from_raw(r.symbolnum());
            (r.is_extern() && id.index() < obj.symbols.len()).then_some(id)
        })
        .collect()
}

/// The global names some object marks significant.
pub(crate) fn significant_names(
    objects: &[MachoObject],
    object_names: &ObjectNames,
) -> FxHashSet<NameId> {
    let mut names = FxHashSet::default();
    for (oi, obj) in objects.iter().enumerate() {
        let oi = ObjectId::from_usize_unchecked(oi);
        let name = |id: SymbolId| object_names.get(InputSymbolId::new(oi, id));
        match table(obj) {
            Some(listed) => names.extend(
                (listed.into_iter())
                    .filter(|&id| obj.symbols[id.index()].is_ext())
                    .map(name),
            ),
            None => names.extend(
                (obj.symbols.iter().enumerate())
                    .filter(|(_, symbol)| symbol.is_ext() && !symbol.is_stab())
                    .map(|(index, _)| name(SymbolId::from_usize_unchecked(index))),
            ),
        }
    }
    names
}

/// Per atom of `obj`: named, and by no significant symbol. None when `obj`
/// has no table to tell.
pub(crate) fn insignificant_atoms(
    obj: &MachoObject,
    oi: ObjectId,
    object_names: &ObjectNames,
    significant: &FxHashSet<NameId>,
) -> Option<Vec<bool>> {
    let listed = table(obj)?;
    let listed: FxHashSet<usize> = listed.into_iter().map(SymbolId::index).collect();
    // 0: unnamed, 1: named insignificantly, 2: significant.
    let mut state = vec![0u8; obj.sections.len()];
    for (index, symbol) in obj.symbols.iter().enumerate() {
        if symbol.is_stab() || !symbol.is_defined_sect() {
            continue;
        }
        let Some(slot) = (obj.sym_sect.get(index)).and_then(|atom| state.get_mut(atom.index()))
        else {
            continue;
        };
        let observed = if symbol.is_ext() {
            let id = InputSymbolId::new(oi, SymbolId::from_usize_unchecked(index));
            significant.contains(&object_names.get(id))
        } else {
            listed.contains(&index)
        };
        *slot = (*slot).max(if observed { 2 } else { 1 });
    }
    Some(state.into_iter().map(|state| state == 1).collect())
}

//! Preserve the aggregate strength of imported symbols across object edits.
use bald_macho_input::MachoObject;
use bald_macho_types::N_WEAK_REF;
use rustc_hash::FxHashSet;

/// Collect names in one symbol pass; only weak declarations need a second list.
pub fn references(
    object: &MachoObject,
    mut name: impl FnMut(usize) -> Option<String>,
    sort: bool,
    live_symbols: Option<&FxHashSet<usize>>,
) -> (Vec<String>, Vec<String>) {
    let strong_names = std::cell::OnceCell::new();
    let mut refs = Vec::new();
    let mut weak_refs = Vec::new();
    for (index, symbol) in object.symbols.iter().enumerate() {
        if symbol.is_stab()
            || !symbol.is_ext()
            || symbol.is_defined_sect()
            || live_symbols.is_some_and(|used| !used.contains(&index))
        {
            continue;
        }
        if let Some(name) = name(index) {
            if symbol.is_undef() && symbol.n_desc & N_WEAK_REF != 0 {
                // Duplicate undefined nlists may disagree: any strong
                // declaration wins, just as in the full resolver.
                let strong = strong_names.get_or_init(|| {
                    object
                        .symbols
                        .iter()
                        .filter(|s| !s.is_stab() && s.is_ext() && s.is_undef() && s.n_desc & N_WEAK_REF == 0)
                        .map(|s| object.sym_name(s))
                        .collect::<FxHashSet<_>>()
                });
                if !strong.contains(object.sym_name(symbol)) {
                    weak_refs.push(name.clone());
                }
            }
            refs.push(name);
        }
    }
    if sort {
        refs.sort_unstable();
        refs.dedup();
    }
    weak_refs.sort_unstable();
    weak_refs.dedup();
    (refs, weak_refs)
}

/// External symbol indices named by relocations in retained atoms.
pub(crate) fn live_symbols(object: &MachoObject, mut live: impl FnMut(usize) -> bool) -> FxHashSet<usize> {
    object
        .sections
        .iter()
        .enumerate()
        .filter(|(index, _)| live(*index))
        .flat_map(|(_, section)| section.relocs.iter())
        .filter(|relocation| relocation.is_extern())
        .map(|relocation| relocation.symbolnum() as usize)
        .collect()
}

/// Resolve providers before reachability, then retain only live import users.
pub fn retain_live(
    imports: &mut bald_macho_core::Imports,
    objects: &[MachoObject],
    names: &bald_macho_names::NameTable,
    object_names: &bald_macho_names::ObjectNames,
    live: &[Vec<bool>],
    required: impl Fn(&str) -> bool,
) {
    let used: FxHashSet<_> = objects
        .iter()
        .enumerate()
        .flat_map(|(object, input)| {
            live_symbols(input, |section| live[object][section]).into_iter().map(move |symbol| {
                object_names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(object, symbol))
            })
        })
        .collect();
    imports.names.retain(|name| used.contains(name) || std::str::from_utf8(names.get(*name)).is_ok_and(&required));
}

/// Keep declaration strength independent of relocation reachability.
pub fn dead_references<'a>(
    object: &MachoObject,
    refs: &[String],
    mut live: impl FnMut(usize) -> bool,
    name: impl Fn(usize) -> &'a [u8],
) -> Vec<String> {
    if refs.is_empty() {
        return Vec::new();
    }
    let mut unused: FxHashSet<&[u8]> = refs.iter().map(|name| name.as_bytes()).collect();
    for (index, section) in object.sections.iter().enumerate() {
        if !live(index) {
            continue;
        }
        for relocation in section.relocs.iter().filter(|relocation| relocation.is_extern()) {
            unused.remove(name(relocation.symbolnum() as usize));
            if unused.is_empty() {
                return Vec::new();
            }
        }
    }
    let mut dead: Vec<_> = unused.into_iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
    dead.sort_unstable();
    dead.dedup();
    dead
}

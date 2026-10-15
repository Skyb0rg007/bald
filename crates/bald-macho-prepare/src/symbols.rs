use anyhow::{Result, bail};
use bald_macho_core::Def;
use bald_macho_ids::{DylibOrdinal, InputSymbolId, ObjectId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Definition as CommonDefinition;
use bald_macho_names::{NameId, NameTable, ObjectNames, diagnostic_symbol};
use bald_macho_types::N_WEAK_REF;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;

pub struct Plan {
    pub globals: FxHashMap<NameId, Def>,
    pub commons: FxHashMap<NameId, CommonDefinition>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub weak_imports: FxHashSet<NameId>,
    /// Weak names whose merged visibility is hidden: every copy is private
    /// extern or auto-hidden. They stay out of the exports.
    pub hidden_weak: FxHashSet<NameId>,
}

pub struct ResolveInputs<'a, 'n> {
    pub aliases: &'a [(String, String)],
    pub objects: &'a [MachoObject<'a>],
    pub base: u64,
    /// `__mh_execute_header`, `__mh_dylib_header` or `__mh_bundle_header`.
    pub header_symbol: &'static [u8],
    pub dylib_uses: &'a [bald_macho_core::DylibUse],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub names: &'a mut NameTable<'n>,
    pub object_names: &'a ObjectNames,
    pub demangle: bool,
    /// Dead-strip liveness, which drops commons nothing live names.
    pub live: Option<&'a bald_macho_live::LiveSections>,
    /// See `MachoOpts::max_default_common_align`.
    pub max_default_common_align: u8,
}

pub fn resolve(input: ResolveInputs<'_, '_>) -> Result<Plan> {
    let ResolveInputs {
        aliases,
        objects,
        base,
        header_symbol,
        dylib_uses,
        import_ordinal,
        names,
        object_names,
        demangle,
        live,
        max_default_common_align,
    } = input;
    // Weak imports read only the objects' references, so they are found
    // while definitions resolve.
    let (globals, weak_imports) = rayon::join(
        || defined_symbols(objects, object_names, demangle),
        || weak_imports(objects, dylib_uses, import_ordinal, object_names),
    );
    let (mut globals, hidden_weak) = globals?;
    globals
        .entry(names.intern_unchecked(b"___dso_handle"))
        .or_insert(Def::Common { addr: base });
    let header = names.intern_unchecked(header_symbol);
    globals.entry(header).or_insert(Def::Common { addr: base });
    let mut commons = common_symbols(objects, &globals, object_names, max_default_common_align);
    if let Some(live) = live {
        commons.retain(|name, _| live.name_is_referenced(name.index()));
    }
    let alias_common_targets = resolve_aliases(aliases, &commons, &mut globals, names, demangle)?;
    Ok(Plan {
        globals,
        commons,
        alias_common_targets,
        weak_imports,
        hidden_weak,
    })
}

fn defined_symbols(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    demangle: bool,
) -> Result<(FxHashMap<NameId, Def>, FxHashSet<NameId>)> {
    use rayon::prelude::*;
    // Each object's external definitions, found in parallel; the merge
    // below stays in object order, so which definition wins is unchanged.
    // (name, definition, if weak whether hidden, symbol index)
    type Definition = (NameId, Def, Option<bool>, usize);
    let per_object: Vec<Vec<Definition>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| {
                    !symbol.is_stab()
                        && symbol.is_ext()
                        && (symbol.is_defined_sect() || symbol.is_absolute())
                })
                .map(|(symbol_index, symbol)| {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    let definition = if symbol.is_absolute() {
                        Def::Absolute {
                            value: symbol.n_value,
                        }
                    } else {
                        Def::Section {
                            obj: ObjectId::from_usize_unchecked(object_index),
                            sect: object.sym_sect[symbol_index],
                            value: symbol.n_value,
                        }
                    };
                    // A weak copy is hidden if private extern or auto-hidden.
                    let weak = symbol
                        .is_weak_def()
                        .then(|| symbol.is_private_ext() || symbol.n_desc & N_WEAK_REF != 0);
                    (name, definition, weak, symbol_index)
                })
                .collect()
        })
        .collect();
    let definitions = per_object.iter().map(Vec::len).sum();
    let mut globals = FxHashMap::with_capacity_and_hasher(definitions, Default::default());
    // Each still-weak name, and whether every copy so far is hidden.
    let mut weak_defs: FxHashMap<NameId, bool> = FxHashMap::default();
    for (object, list) in objects.iter().zip(&per_object) {
        for &(name, definition, weak, symbol_index) in list {
            match globals.entry(name) {
                Entry::Occupied(_) if weak.is_some() => {
                    if let (Some(hidden), Some(merged)) = (weak, weak_defs.get_mut(&name)) {
                        *merged &= hidden;
                    }
                }
                Entry::Occupied(mut entry) if weak_defs.remove(&name).is_some() => {
                    entry.insert(definition);
                }
                Entry::Occupied(_) => bail!(
                    "duplicate symbol: {}",
                    diagnostic_symbol(object.sym_name(&object.symbols[symbol_index]), demangle)
                ),
                Entry::Vacant(entry) => {
                    if let Some(hidden) = weak {
                        weak_defs.insert(name, hidden);
                    }
                    entry.insert(definition);
                }
            }
        }
    }
    let hidden_weak = (weak_defs.into_iter())
        .filter(|&(_, hidden)| hidden)
        .map(|(name, _)| name)
        .collect();
    Ok((globals, hidden_weak))
}

fn common_symbols(
    objects: &[MachoObject],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    max_default_align: u8,
) -> FxHashMap<NameId, CommonDefinition> {
    use rayon::prelude::*;
    // Each name keeps its largest size and alignment, whatever the order,
    // so objects are scanned in parallel.
    // Mach-O common alignment has four bits; keep the gathered records as
    // compact as before adding visibility rather than nesting padded structs.
    let found: Vec<Vec<(NameId, u64, u8, bool)>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| symbol.is_common())
                .filter_map(|(symbol_index, symbol)| {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    (!globals.contains_key(&name)).then(|| {
                        (
                            name,
                            symbol.n_value,
                            // As ld64: one without an alignment of its
                            // own is aligned to its size, up to a cap.
                            match symbol.comm_align() {
                                0 => (symbol.n_value.checked_next_power_of_two())
                                    .map_or(64, |size| size.trailing_zeros() as u8)
                                    .min(max_default_align),
                                align => align as u8,
                            },
                            symbol.is_private_ext(),
                        )
                    })
                })
                .collect()
        })
        .collect();
    let mut commons: FxHashMap<NameId, CommonDefinition> = FxHashMap::default();
    for (name, size, align, private) in found.into_iter().flatten() {
        let definition = CommonDefinition {
            size,
            align: u32::from(align),
            private,
        };
        let entry = commons.entry(name).or_insert(definition);
        entry.size = entry.size.max(definition.size);
        entry.align = entry.align.max(definition.align);
        entry.private &= definition.private;
    }
    commons
}

fn resolve_aliases(
    aliases: &[(String, String)],
    commons: &FxHashMap<NameId, CommonDefinition>,
    globals: &mut FxHashMap<NameId, Def>,
    names: &mut NameTable,
    demangle: bool,
) -> Result<FxHashMap<NameId, NameId>> {
    let mut common_targets = FxHashMap::default();
    let mut alias_names = FxHashSet::default();
    for (_, alias) in aliases {
        let alias_id = names.intern_unchecked(alias.as_bytes());
        if !alias_names.insert(alias_id)
            || globals.contains_key(&alias_id)
            || commons.contains_key(&alias_id)
        {
            bail!(
                "duplicate symbol: {}",
                diagnostic_symbol(alias.as_bytes(), demangle)
            );
        }
    }
    let mut pending: Vec<_> = aliases
        .iter()
        .map(|(real, alias)| (real.as_str(), alias.as_str()))
        .collect();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let mut progressed = false;
        for (real, alias) in pending {
            let real_id = names.intern_unchecked(real.as_bytes());
            let alias_id = names.intern_unchecked(alias.as_bytes());
            let common_target = common_targets
                .get(&real_id)
                .copied()
                .or_else(|| commons.contains_key(&real_id).then_some(real_id));
            if let Some(target) = common_target {
                globals.insert(alias_id, Def::Common { addr: 0 });
                common_targets.insert(alias_id, target);
                progressed = true;
            } else if let Some(&definition) = globals.get(&real_id) {
                globals.insert(alias_id, definition);
                progressed = true;
            } else {
                next.push((real, alias));
            }
        }
        if !progressed {
            let (real, alias) = next[0];
            bail!(
                "-alias {} {}: no definition of {} in this link",
                diagnostic_symbol(real.as_bytes(), demangle),
                diagnostic_symbol(alias.as_bytes(), demangle),
                diagnostic_symbol(real.as_bytes(), demangle),
            );
        }
        pending = next;
    }
    Ok(common_targets)
}

fn weak_imports(
    objects: &[MachoObject],
    dylib_uses: &[bald_macho_core::DylibUse],
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    object_names: &ObjectNames,
) -> FxHashSet<NameId> {
    // A name is weakly imported when every reference to it is weak. Most
    // links have no weak references at all, so gather those first and only
    // then strike the names some other reference needs strongly.
    use rayon::prelude::*;
    let references = |weak_reference: bool| {
        objects
            .par_iter()
            .enumerate()
            .flat_map_iter(move |(object_index, object)| {
                object
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(move |(_, symbol)| {
                        !symbol.is_stab()
                            && symbol.is_ext()
                            && symbol.is_undef()
                            && (symbol.n_desc & N_WEAK_REF != 0) == weak_reference
                    })
                    .map(move |(symbol_index, _)| {
                        object_names.get(InputSymbolId::from_indices_unchecked(
                            object_index,
                            symbol_index,
                        ))
                    })
            })
    };
    let mut weak: FxHashSet<NameId> = references(true).collect();
    if !weak.is_empty() {
        for name in references(false).collect::<Vec<_>>() {
            weak.remove(&name);
        }
    }
    let weak_ordinals: FxHashSet<DylibOrdinal> = dylib_uses
        .iter()
        .enumerate()
        .filter(|(_, dylib_use)| dylib_use.weak)
        .map(|(index, _)| DylibOrdinal::from_load_command_index_unchecked(index))
        .collect();
    for (name, ordinal) in import_ordinal {
        if weak_ordinals.contains(ordinal) {
            weak.insert(*name);
        }
    }
    weak
}

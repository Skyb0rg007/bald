use anyhow::{Result, bail};
use bald_macho::N_WEAK_REF;
use bald_macho_core::Def;
use bald_macho_ids::{DylibOrdinal, InputSymbolId, ObjectId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames, diagnostic_symbol};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Plan {
    pub globals: FxHashMap<NameId, Def>,
    pub commons: FxHashMap<NameId, (u64, u32)>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub weak_imports: FxHashSet<NameId>,
}

pub struct ResolveInputs<'a> {
    pub aliases: &'a [(String, String)],
    pub objects: &'a [MachoObject<'a>],
    pub base: u64,
    pub dylib: bool,
    pub weak_dylibs: &'a [bool],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub names: &'a mut NameTable,
    pub object_names: &'a ObjectNames,
    pub demangle: bool,
}

pub fn resolve(input: ResolveInputs<'_>) -> Result<Plan> {
    let ResolveInputs {
        aliases,
        objects,
        base,
        dylib,
        weak_dylibs,
        import_ordinal,
        names,
        object_names,
        demangle,
    } = input;
    let mut globals = defined_symbols(objects, object_names, demangle)?;
    globals
        .entry(names.intern_unchecked(b"___dso_handle"))
        .or_insert(Def::Common { addr: base });
    let header = names.intern_unchecked(if dylib {
        b"__mh_dylib_header"
    } else {
        b"__mh_execute_header"
    });
    globals.entry(header).or_insert(Def::Common { addr: base });
    let commons = common_symbols(objects, &globals, object_names);
    let alias_common_targets = resolve_aliases(aliases, &commons, &mut globals, names, demangle)?;
    let weak_imports = weak_imports(objects, weak_dylibs, import_ordinal, object_names);
    Ok(Plan {
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    })
}

fn defined_symbols(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    demangle: bool,
) -> Result<FxHashMap<NameId, Def>> {
    let definitions = objects
        .iter()
        .flat_map(|object| &object.symbols)
        .filter(|symbol| !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect())
        .count();
    let mut globals = FxHashMap::with_capacity_and_hasher(definitions, Default::default());
    let mut weak_defs: FxHashSet<NameId> = FxHashSet::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                continue;
            }
            let name_bytes = object.sym_name(symbol);
            let name = object_names.get(InputSymbolId::from_indices_unchecked(
                object_index,
                symbol_index,
            ));
            let definition = Def::Section {
                obj: ObjectId::from_usize_unchecked(object_index),
                sect: object.sym_sect[symbol_index],
                value: symbol.n_value,
            };
            match globals.get(&name) {
                Some(_) if symbol.is_weak_def() => {}
                Some(_) if weak_defs.remove(&name) => {
                    globals.insert(name, definition);
                }
                Some(_) => bail!(
                    "duplicate symbol: {}",
                    diagnostic_symbol(name_bytes, demangle)
                ),
                None => {
                    if symbol.is_weak_def() {
                        weak_defs.insert(name);
                    }
                    globals.insert(name, definition);
                }
            }
        }
    }
    Ok(globals)
}

fn common_symbols(
    objects: &[MachoObject],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
) -> FxHashMap<NameId, (u64, u32)> {
    let mut commons = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if !symbol.is_common() {
                continue;
            }
            let name = object_names.get(InputSymbolId::from_indices_unchecked(
                object_index,
                symbol_index,
            ));
            if globals.contains_key(&name) {
                continue;
            }
            let entry = commons.entry(name).or_insert((0, 0));
            entry.0 = entry.0.max(symbol.n_value);
            entry.1 = entry.1.max(symbol.comm_align());
        }
    }
    commons
}

fn resolve_aliases(
    aliases: &[(String, String)],
    commons: &FxHashMap<NameId, (u64, u32)>,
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
    weak_dylibs: &[bool],
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    object_names: &ObjectNames,
) -> FxHashSet<NameId> {
    // A name is weakly imported when every reference to it is weak. Most
    // links have no weak references at all, so gather those first and only
    // then strike the names some other reference needs strongly.
    let references = |weak_reference: bool| {
        objects
            .iter()
            .enumerate()
            .flat_map(move |(object_index, object)| {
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
        for name in references(false) {
            weak.remove(&name);
        }
    }
    let weak_ordinals: FxHashSet<DylibOrdinal> = weak_dylibs
        .iter()
        .enumerate()
        .filter(|(_, weak)| **weak)
        .map(|(index, _)| DylibOrdinal::from_load_command_index_unchecked(index))
        .collect();
    for (name, ordinal) in import_ordinal {
        if weak_ordinals.contains(ordinal) {
            weak.insert(*name);
        }
    }
    weak
}

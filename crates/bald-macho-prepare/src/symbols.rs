use anyhow::{Result, bail};
use bald_macho::N_WEAK_REF;
use bald_macho_core::{Def, MachoOpts};
use bald_macho_input::MachoObject;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Plan {
    pub globals: FxHashMap<Vec<u8>, Def>,
    pub commons: FxHashMap<Vec<u8>, (u64, u32)>,
    pub alias_common_targets: FxHashMap<Vec<u8>, Vec<u8>>,
    pub weak_imports: FxHashSet<Vec<u8>>,
}

pub fn resolve(
    opts: &MachoOpts<'_>,
    objects: &[MachoObject],
    base: u64,
    dylib: bool,
    weak_dylibs: &[bool],
    import_ordinal: &FxHashMap<Vec<u8>, i64>,
) -> Result<Plan> {
    let mut globals = defined_symbols(objects)?;
    globals
        .entry(b"___dso_handle".to_vec())
        .or_insert(Def::Common { addr: base });
    globals
        .entry(if dylib {
            b"__mh_dylib_header".to_vec()
        } else {
            b"__mh_execute_header".to_vec()
        })
        .or_insert(Def::Common { addr: base });
    let commons = common_symbols(objects, &globals);
    let alias_common_targets = resolve_aliases(opts, &commons, &mut globals)?;
    let weak_imports = weak_imports(objects, weak_dylibs, import_ordinal);
    Ok(Plan {
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    })
}

fn defined_symbols(objects: &[MachoObject]) -> Result<FxHashMap<Vec<u8>, Def>> {
    let mut globals = FxHashMap::default();
    let mut weak_defs: FxHashSet<&[u8]> = FxHashSet::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object.sym_name(symbol);
            let definition = Def::Section {
                obj: object_index,
                sect: object.sym_sect[symbol_index] as usize,
                value: symbol.n_value,
            };
            match globals.get(name) {
                Some(_) if symbol.is_weak_def() => {}
                Some(_) if weak_defs.remove(&name) => {
                    globals.insert(name.to_vec(), definition);
                }
                Some(_) => bail!("duplicate symbol: {}", String::from_utf8_lossy(name)),
                None => {
                    if symbol.is_weak_def() {
                        weak_defs.insert(name);
                    }
                    globals.insert(name.to_vec(), definition);
                }
            }
        }
    }
    Ok(globals)
}

fn common_symbols(
    objects: &[MachoObject],
    globals: &FxHashMap<Vec<u8>, Def>,
) -> FxHashMap<Vec<u8>, (u64, u32)> {
    let mut commons = FxHashMap::default();
    for object in objects {
        for symbol in &object.symbols {
            if !symbol.is_common() {
                continue;
            }
            let name = object.sym_name(symbol);
            if globals.contains_key(name) {
                continue;
            }
            let entry = commons.entry(name.to_vec()).or_insert((0, 0));
            entry.0 = entry.0.max(symbol.n_value);
            entry.1 = entry.1.max(symbol.comm_align());
        }
    }
    commons
}

fn resolve_aliases(
    opts: &MachoOpts<'_>,
    commons: &FxHashMap<Vec<u8>, (u64, u32)>,
    globals: &mut FxHashMap<Vec<u8>, Def>,
) -> Result<FxHashMap<Vec<u8>, Vec<u8>>> {
    let mut common_targets = FxHashMap::default();
    let mut names = FxHashSet::default();
    for (_, alias) in opts.aliases {
        if !names.insert(alias.as_bytes())
            || globals.contains_key(alias.as_bytes())
            || commons.contains_key(alias.as_bytes())
        {
            bail!("duplicate symbol: {alias}");
        }
    }
    let mut pending: Vec<_> = opts
        .aliases
        .iter()
        .map(|(real, alias)| (real.as_str(), alias.as_str()))
        .collect();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let mut progressed = false;
        for (real, alias) in pending {
            let common_target = common_targets.get(real.as_bytes()).cloned().or_else(|| {
                commons
                    .contains_key(real.as_bytes())
                    .then(|| real.as_bytes().to_vec())
            });
            if let Some(target) = common_target {
                globals.insert(alias.as_bytes().to_vec(), Def::Common { addr: 0 });
                common_targets.insert(alias.as_bytes().to_vec(), target);
                progressed = true;
            } else if let Some(&definition) = globals.get(real.as_bytes()) {
                globals.insert(alias.as_bytes().to_vec(), definition);
                progressed = true;
            } else {
                next.push((real, alias));
            }
        }
        if !progressed {
            let (real, alias) = next[0];
            bail!("-alias {real} {alias}: no definition of {real} in this link");
        }
        pending = next;
    }
    Ok(common_targets)
}

fn weak_imports(
    objects: &[MachoObject],
    weak_dylibs: &[bool],
    import_ordinal: &FxHashMap<Vec<u8>, i64>,
) -> FxHashSet<Vec<u8>> {
    let mut strong = FxHashSet::default();
    let mut weak = FxHashSet::default();
    for object in objects {
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_undef() {
                continue;
            }
            let name = object.sym_name(symbol);
            if symbol.n_desc & N_WEAK_REF != 0 {
                weak.insert(name.to_vec());
            } else {
                strong.insert(name);
            }
        }
    }
    weak.retain(|name| !strong.contains(name.as_slice()));
    let weak_ordinals: FxHashSet<i64> = weak_dylibs
        .iter()
        .enumerate()
        .filter(|(_, weak)| **weak)
        .map(|(index, _)| (index + 1) as i64)
        .collect();
    for (name, ordinal) in import_ordinal {
        if weak_ordinals.contains(ordinal) {
            weak.insert(name.clone());
        }
    }
    weak
}

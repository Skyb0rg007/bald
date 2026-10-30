//! Resolve aliases to local definitions, commons, or canonical dylib imports.
use anyhow::{Result, bail};
use bald_macho_core::Def;
use bald_macho_ids::DylibOrdinal;
use bald_macho_link_synthetics::common::Definition as CommonDefinition;
use bald_macho_names::{NameId, NameTable, diagnostic_symbol};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Resolved {
    pub warnings: Vec<String>,
    pub commons: FxHashMap<NameId, NameId>,
    pub imports: FxHashMap<NameId, NameId>,
}

pub fn resolve(
    aliases: &[(String, String)],
    commons: &FxHashMap<NameId, CommonDefinition>,
    globals: &mut FxHashMap<NameId, Def>,
    names: &mut NameTable,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    demangle: bool,
    required: impl Fn(NameId) -> bool,
) -> Result<Resolved> {
    resolve_inner::<false>(
        aliases,
        commons,
        globals,
        names,
        import_ordinal,
        demangle,
        required,
    )
}

pub fn resolve_with_warnings(
    aliases: &[(String, String)],
    commons: &FxHashMap<NameId, CommonDefinition>,
    globals: &mut FxHashMap<NameId, Def>,
    names: &mut NameTable,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    demangle: bool,
    required: impl Fn(NameId) -> bool,
) -> Result<Resolved> {
    resolve_inner::<true>(
        aliases,
        commons,
        globals,
        names,
        import_ordinal,
        demangle,
        required,
    )
}

fn resolve_inner<const WARN_MISSING: bool>(
    aliases: &[(String, String)],
    commons: &FxHashMap<NameId, CommonDefinition>,
    globals: &mut FxHashMap<NameId, Def>,
    names: &mut NameTable,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    demangle: bool,
    required: impl Fn(NameId) -> bool,
) -> Result<Resolved> {
    let mut warnings = Vec::new();
    let mut import_targets = FxHashMap::default();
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
        .enumerate()
        .filter_map(|(index, (_, alias))| {
            let id = names.intern_unchecked(alias.as_bytes());
            required(id).then_some((index, None, id))
        })
        .collect();
    while !pending.is_empty() {
        let mut progressed = false;
        pending.retain_mut(|(index, real_id, alias_id)| {
            // Resolve each source name on first visit, preserving interning
            // order; later passes reuse both IDs instead of hashing the names.
            let real_id = *real_id
                .get_or_insert_with(|| names.intern_unchecked(aliases[*index].0.as_bytes()));
            let alias_id = *alias_id;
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
            } else if let Some(target) = import_targets
                .get(&real_id)
                .copied()
                .or_else(|| import_ordinal.contains_key(&real_id).then_some(real_id))
            {
                import_targets.insert(alias_id, target);
                progressed = true;
            } else {
                return true;
            }
            false
        });
        if !progressed && WARN_MISSING {
            for (index, _, _) in &pending {
                let (real, alias) = &aliases[*index];
                warnings.push(format!(
                    "undefined base symbol '{}' for alias '{}'",
                    diagnostic_symbol(real.as_bytes(), demangle),
                    diagnostic_symbol(alias.as_bytes(), demangle)
                ));
            }
            break;
        }
        if !progressed {
            let (real, alias) = &aliases[pending[0].0];
            bail!(
                "-alias {} {}: no definition of {} in this link",
                diagnostic_symbol(real.as_bytes(), demangle),
                diagnostic_symbol(alias.as_bytes(), demangle),
                diagnostic_symbol(real.as_bytes(), demangle),
            );
        }
    }
    Ok(Resolved {
        warnings,
        commons: common_targets,
        imports: import_targets,
    })
}

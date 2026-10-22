//! Resolve aliases to local definitions, commons, or canonical dylib imports.
use anyhow::{Result, bail};
use bald_macho_core::Def;
use bald_macho_ids::DylibOrdinal;
use bald_macho_link_synthetics::common::Definition as CommonDefinition;
use bald_macho_names::{NameId, NameTable, diagnostic_symbol};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Resolved {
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
        .filter(|(_, alias)| required(names.intern_unchecked(alias.as_bytes())))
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
            } else if let Some(target) = import_targets
                .get(&real_id)
                .copied()
                .or_else(|| import_ordinal.contains_key(&real_id).then_some(real_id))
            {
                import_targets.insert(alias_id, target);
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
    Ok(Resolved {
        commons: common_targets,
        imports: import_targets,
    })
}

//! Folding `.symver` names into the plain definitions they were made from:
//! `foo@@V` satisfies references to `foo` and `foo@V`, and the `foo` that
//! `.symver foo,foo@V` leaves beside `foo@V` is the same symbol.

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_input_name::NameHashKeys;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_resolve_types::{Definition, Global, RANK_UNDEF, Shard, lookup_gidx};
use bald_version_script::{ExportVersion, VersionScript};

#[derive(Clone, Copy)]
pub struct SymverInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub shards: &'a [Shard],
    pub name_hash_keys: &'a NameHashKeys,
    pub version_script: Option<&'a VersionScript>,
}

/// A versioned definition: its global, name, the `@`'s offset, and what
/// it is defined as.
type Versioned<'link> = (GlobalId, &'link [u8], usize, Definition, SymbolValue, u8);

/// Point every reference to a name a versioned definition stands for at
/// that definition, and refuse two default versions of one name.
pub fn fold_versions<'link>(
    globals: &mut [Global<'link>],
    file_globals: &mut [&'link mut [GlobalId]],
    inputs: SymverInputs<'_, 'link>,
    errors: &mut Vec<String>,
) {
    let SymverInputs {
        files,
        shards,
        name_hash_keys,
        version_script,
    } = inputs;
    let (defaults, compat): (Vec<Versioned<'link>>, Vec<Versioned<'link>>) = globals
        .par_iter()
        .enumerate()
        .filter_map(|(index, global)| {
            // Only a definition can be a version; skip scanning the names of
            // the rest.
            if global.rank == RANK_UNDEF {
                return None;
            }
            // Parsing noted which objects have `@` in any global name, so
            // most definitions need no scan of their (cold) names.
            if let Definition::Section(section) = global.def
                && !files[section.file.index()].versioned_globals
            {
                return None;
            }
            let at = memchr::memchr(b'@', global.name)?;
            Some((
                GlobalId::from_usize_unchecked(index),
                global.name,
                at,
                global.def,
                global.value,
                global.rank,
            ))
        })
        .partition(|&(_, name, at, ..)| name.get(at + 1) == Some(&b'@'));
    let mut aliases = FxHashMap::default();
    // A name has one default version: GNU ld refuses foo@@V1 beside foo@@V2.
    let mut default_of: FxHashMap<&[u8], &[u8]> = FxHashMap::default();
    // The same symbol, as `.symver foo,foo@@V` leaves it: one definition.
    let same_symbol = |a: Definition, b: Definition| match (a, b) {
        (Definition::Section(a), Definition::Section(b)) => {
            let object = &files[a.file.index()];
            a.file == b.file
                && object.sym_real_section(a.sym.index()).is_some()
                && object.sym_real_section(a.sym.index()) == object.sym_real_section(b.sym.index())
                && object.symbols[a.sym.index()].st_value == object.symbols[b.sym.index()].st_value
        }
        _ => false,
    };
    // A default-version definition also satisfies unversioned references and
    // explicit requests for that same version. Preserve the definition's own
    // spelling for dynamic version metadata.
    for (canonical, name, at, def, value, rank) in defaults {
        if let Some(other) = default_of.insert(&name[..at], name) {
            errors.push(format!(
                "multiple definition of `{}': {} and {} are both default versions",
                String::from_utf8_lossy(&name[..at]),
                String::from_utf8_lossy(other),
                String::from_utf8_lossy(name)
            ));
        }
        let mut versioned = name.to_vec();
        versioned.remove(at);
        for alias in [&name[..at], versioned.as_slice()] {
            if let Some(index) = lookup_gidx(shards, name_hash_keys, alias) {
                let global = &mut globals[index.index()];
                // A plain definition that is the versioned symbol itself
                // folds into it, as in lld: only foo@@V is exported.
                if global.rank == RANK_UNDEF || same_symbol(global.def, def) {
                    global.def = def;
                    global.value = value;
                    global.rank = rank;
                    aliases.insert(index, canonical);
                }
            }
        }
    }
    // `.symver foo,foo@V` defines foo too. Unless the version script binds
    // foo to another version, GNU ld and lld make foo@V the symbol and drop
    // foo (glibc's compat_symbol relies on it): foo bound to V folds
    // wherever it is defined, an unbound foo only if it is foo@V itself.
    if let Some(script) = version_script {
        for (canonical, name, at, def, value, rank) in compat {
            if aliases.contains_key(&canonical) {
                continue;
            }
            let (base, version) = (&name[..at], &name[at + 1..]);
            let Some(index) = lookup_gidx(shards, name_hash_keys, base) else {
                continue;
            };
            let global = &mut globals[index.index()];
            if global.rank == RANK_UNDEF || aliases.contains_key(&index) {
                continue;
            }
            let folds = match script.classify(base) {
                Some(ExportVersion::Node(node)) => {
                    script.nodes[node].name.as_deref().map(str::as_bytes) == Some(version)
                }
                _ => same_symbol(global.def, def),
            };
            if folds {
                global.def = def;
                global.value = value;
                global.rank = rank;
                aliases.insert(index, canonical);
            }
        }
    }
    if !aliases.is_empty() {
        file_globals.par_iter_mut().for_each(|indices| {
            for index in indices.iter_mut() {
                if let Some(&canonical) = aliases.get(index) {
                    *index = canonical;
                }
            }
        });
    }
}

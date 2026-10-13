//! Folding `.symver` names into the plain definitions they were made from:
//! `foo@@V` satisfies references to `foo` and `foo@V`, and the `foo` that
//! `.symver foo,foo@V` leaves beside `foo@V` is the same symbol.

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_input_name::NameHashKeys;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_resolve_types::{
    Definition, Global, RANK_STRONG, RANK_UNDEF, Shard, intern_alias, lookup_gidx, merge_visibility,
};
use bald_version_script::VersionScript;

const STV_HIDDEN: u8 = 2;

pub struct SymverInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub shards: &'a mut [Shard],
    pub name_hash_keys: &'a NameHashKeys,
    pub version_script: Option<&'a VersionScript>,
    /// `-z muldefs`: two strong `foo`s keep the first instead of erroring.
    pub allow_multiple_definitions: bool,
    /// `--defsym alias=target` pairs: an alias names its own definition,
    /// which no `alias@@V` stands for.
    pub defsym_aliases: &'a [(String, String)],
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
        allow_multiple_definitions,
        defsym_aliases,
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
            let at = bald_byte_search::find(b'@', global.name)?;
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
    // Input order, for "the first of two weak definitions wins".
    // A tentative definition never ties with a versioned one (it beats a
    // weak definition and loses to a strong one), so its place is moot.
    let order = |def: Definition| match def {
        Definition::Section(r) => Some((r.file.index(), r.sym.index())),
        Definition::Common { .. } => Some((usize::MAX, usize::MAX)),
        _ => None,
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
            // `--defsym foo=bar` defines plain foo, which references then
            // take (GNU ld and lld), and which alone is exported as foo@@V.
            if alias.len() == at
                && (defsym_aliases.iter()).any(|(defsym, _)| defsym.as_bytes() == alias)
            {
                globals[canonical.index()].visibility = STV_HIDDEN;
                continue;
            }
            let found = lookup_gidx(shards, name_hash_keys, alias);
            // No object names plain foo, but a shared library may: let foo
            // find foo@@V, as in GNU ld and lld.
            if found.is_none() && alias.len() == at {
                intern_alias(shards, name_hash_keys, alias, canonical);
            }
            if let Some(index) = found {
                let global = &mut globals[index.index()];
                // A plain definition that is the versioned symbol itself
                // folds into it, as in lld: only foo@@V is exported.
                let mut folds = global.rank == RANK_UNDEF || same_symbol(global.def, def);
                // Another plain definition is a second definition of foo,
                // which foo@@V is: strong beats weak, the first of two weak
                // ones wins, and two strong ones are a duplicate (GNU ld and
                // lld). A losing foo@@V stays in the output hidden, as a
                // losing weak definition does, and its references take foo.
                if !folds
                    && alias.len() == at
                    && let (Some(plain), Some(versioned)) = (order(global.def), order(def))
                {
                    if global.rank == RANK_STRONG
                        && rank == RANK_STRONG
                        && !allow_multiple_definitions
                    {
                        errors.push(format!(
                            "duplicate symbol: {} defined in both {} and {}",
                            String::from_utf8_lossy(name),
                            files[plain.0].name,
                            files[versioned.0].name
                        ));
                    }
                    folds = rank > global.rank || (rank == global.rank && versioned < plain);
                    if !folds {
                        globals[canonical.index()].visibility = STV_HIDDEN;
                        aliases.insert(canonical, index);
                        continue;
                    }
                }
                if folds {
                    let global = &mut globals[index.index()];
                    global.def = def;
                    global.value = value;
                    global.rank = rank;
                    // A hidden reference to foo hides foo@@V, the symbol
                    // it now is.
                    let visibility = global.visibility;
                    let versioned = &mut globals[canonical.index()];
                    versioned.visibility = merge_visibility(versioned.visibility, visibility);
                    aliases.insert(index, canonical);
                }
            }
        }
    }
    // `.symver foo,foo@V` defines foo too. As in GNU ld, a foo that is
    // foo@V's own definition becomes foo@V, whatever the version script
    // says (glibc's compat_symbol relies on it). Another definition of foo
    // stays itself, but if the script lists foo by name under V, ld hides
    // it rather than export foo@@V beside foo@V.
    for (canonical, name, at, def, value, rank) in compat {
        if aliases.contains_key(&canonical) {
            continue;
        }
        let (base, version) = (&name[..at], &name[at + 1..]);
        let Some(index) = lookup_gidx(shards, name_hash_keys, base) else {
            continue;
        };
        let global = &mut globals[index.index()];
        // A foo that is only foo@@V's other spelling is not plain foo.
        if global.rank == RANK_UNDEF || aliases.contains_key(&index) || global.name != base {
            continue;
        }
        if same_symbol(global.def, def) {
            global.def = def;
            global.value = value;
            global.rank = rank;
            let visibility = global.visibility;
            let canonical_global = &mut globals[canonical.index()];
            canonical_global.visibility = merge_visibility(canonical_global.visibility, visibility);
            aliases.insert(index, canonical);
        } else if version_script.is_some_and(|script| {
            script.exact_global_node(base).is_some_and(|node| {
                script.nodes[node].name.as_deref().map(str::as_bytes) == Some(version)
            })
        }) {
            global.visibility = STV_HIDDEN;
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

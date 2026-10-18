//! Folding `.symver` names into the plain definitions they were made from:
//! `foo@@V` satisfies references to `foo` and `foo@V`, and the `foo` that
//! `.symver foo,foo@V` leaves beside `foo@V` is the same symbol.

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::{SHF_TLS, STT_NOTYPE, STT_TLS};
use bald_input_name::NameHashKeys;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_resolve_types::{
    Definition, Global, RANK_STRONG, RANK_UNDEF, Shard, TLS_PLAIN_REFERENCE, TLS_REFERENCE,
    intern_alias, lookup_gidx, merge_visibility,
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
    pub defsyms: &'a [(String, u64)],
    pub tls_candidates: &'a mut Vec<GlobalId>,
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
        defsyms,
        tls_candidates,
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
    // Build once rather than compare every version with every --defsym.
    let explicit_names: FxHashSet<&[u8]> = if defaults.is_empty() {
        FxHashSet::default()
    } else {
        defsyms
            .iter()
            .map(|(name, _)| name.as_bytes())
            .chain(defsym_aliases.iter().map(|(name, _)| name.as_bytes()))
            .collect()
    };
    let mut aliases = Aliases::default();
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
            // `--defsym foo=bar` or `foo=123` defines plain foo, which references then
            // take (GNU ld and lld), and which alone is exported as foo@@V.
            if alias.len() == at && explicit_names.contains(alias) {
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
                        aliases.insert(canonical, index, globals, files);
                        globals[canonical.index()].visibility = STV_HIDDEN;
                        continue;
                    }
                }
                if folds {
                    aliases.insert(index, canonical, globals, files);
                    let global = &mut globals[index.index()];
                    global.def = def;
                    global.value = value;
                    global.rank = rank;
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
        if aliases.targets.contains_key(&canonical) {
            continue;
        }
        let (base, version) = (&name[..at], &name[at + 1..]);
        let Some(index) = lookup_gidx(shards, name_hash_keys, base) else {
            continue;
        };
        let global = &mut globals[index.index()];
        // A foo that is only foo@@V's other spelling is not plain foo.
        if global.rank == RANK_UNDEF || aliases.targets.contains_key(&index) || global.name != base
        {
            continue;
        }
        if same_symbol(global.def, def) {
            aliases.insert(index, canonical, globals, files);
            let global = &mut globals[index.index()];
            global.def = def;
            global.value = value;
            global.rank = rank;
        } else if version_script.is_some_and(|script| {
            script.exact_global_node(base).is_some_and(|node| {
                script.nodes[node].name.as_deref().map(str::as_bytes) == Some(version)
            })
        }) {
            global.visibility = STV_HIDDEN;
        }
    }
    aliases.apply(globals, file_globals, tls_candidates, files);
}

/// Capture constraints before overwriting a losing definition or hiding its
/// redundant spelling. The artificial HIDDEN on that spelling must not hide
/// the winner; the original ELF visibility must constrain it in either direction.
#[derive(Default)]
struct Aliases {
    targets: FxHashMap<GlobalId, GlobalId>,
    constraints: Vec<Constraint>,
}

struct Constraint {
    source: GlobalId,
    visibility: u8,
    tls: u8,
}

fn definition_tls(global: &Global<'_>, files: &[FileRef<'_>]) -> u8 {
    match global.def {
        Definition::Section(r) => {
            let file = files[r.file.index()];
            let symbol = &file.symbols[r.sym.index()];
            let is_tls = symbol.sym_type() == STT_TLS
                || (symbol.sym_type() == STT_NOTYPE
                    && file.sym_real_section(r.sym.index()).is_some_and(|section| {
                        file.sections[section.index()].sh_flags & SHF_TLS != 0
                    }));
            if is_tls {
                TLS_REFERENCE
            } else {
                TLS_PLAIN_REFERENCE
            }
        }
        Definition::Common { .. } | Definition::Absolute(_) => TLS_PLAIN_REFERENCE,
        _ => 0,
    }
}

impl Aliases {
    fn insert(
        &mut self,
        source: GlobalId,
        target: GlobalId,
        globals: &[Global<'_>],
        files: &[FileRef<'_>],
    ) {
        if source == target {
            return;
        }
        let global = &globals[source.index()];
        // Keep ordinary function versions on the original compact-map path.
        // Only a TLS competitor needs the original definition's addressing
        // model: the shard fast path omits non-TLS definitions' plain bit.
        let tls = if (global.tls | globals[target.index()].tls) & TLS_REFERENCE != 0 {
            global.tls | definition_tls(global, files)
        } else {
            0
        };
        if global.visibility != 0 || tls != 0 {
            self.constraints.push(Constraint {
                source,
                visibility: global.visibility,
                tls,
            });
        }
        self.targets.insert(source, target);
    }

    fn apply(
        self,
        globals: &mut [Global<'_>],
        file_globals: &mut [&mut [GlobalId]],
        tls_candidates: &mut Vec<GlobalId>,
        files: &[FileRef<'_>],
    ) {
        if self.targets.is_empty() {
            return;
        }
        if !self.constraints.is_empty() {
            for constraint in self.constraints {
                let target = self.targets[&constraint.source];
                let global = &mut globals[target.index()];
                if constraint.tls != 0 {
                    global.tls |= constraint.tls | definition_tls(global, files);
                    if global.tls & TLS_REFERENCE != 0 {
                        tls_candidates.push(target);
                    }
                }
                // Visibility constrains the final export too, when plain foo
                // folds into its own compatibility version. Keep the existing
                // reference bindings: explicit foo@V can retain a losing weak
                // body even when plain foo has a stronger definition (GNU ld).
                if constraint.visibility != 0 {
                    let mut target = target;
                    loop {
                        let global = &mut globals[target.index()];
                        global.visibility =
                            merge_visibility(global.visibility, constraint.visibility);
                        let Some(&next) = self.targets.get(&target) else {
                            break;
                        };
                        target = next;
                    }
                }
            }
            for id in tls_candidates.iter_mut() {
                if let Some(&target) = self.targets.get(id) {
                    *id = target;
                }
            }
        }
        file_globals.par_iter_mut().for_each(|indices| {
            for index in indices.iter_mut() {
                if let Some(&canonical) = self.targets.get(index) {
                    *index = canonical;
                }
            }
        });
    }
}

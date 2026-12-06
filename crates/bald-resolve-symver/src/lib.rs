//! Folding `.symver` names into the plain definitions they were made from:
//! `foo@@V` satisfies references to `foo` and `foo@V`, and the `foo` that
//! `.symver foo,foo@V` leaves beside `foo@V` is the same symbol.

pub mod dynamic_defaults;

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::{SHF_TLS, STT_NOTYPE, STT_TLS};
use bald_input_name::NameHashKeys;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_resolve_types::{
    Definition, Global, PositionalHistory, RANK_STRONG, RANK_UNDEF, NameIndex, StrongReference, TLS_PLAIN_REFERENCE,
    TLS_REFERENCE, intern_alias, lookup_gidx, merge_visibility,
};
use bald_version_script::VersionScript;

const STV_HIDDEN: u8 = 2;

pub struct SymverInputs<'a, 'link> {
    pub storage: &'link bald_input_storage::LinkStorage,
    pub excluded_libraries: &'a [String],
    pub excluded_lto: Option<&'a FxHashSet<Vec<u8>>>,
    pub lazy_definitions: &'a [&'a [u8]],
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
    pub shards: &'a mut NameIndex<'link>,
    pub name_hash_keys: &'a NameHashKeys,
    pub version_script: Option<&'a VersionScript>,
    /// `-z muldefs`: two strong `foo`s keep the first instead of erroring.
    pub allow_multiple_definitions: bool,
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    /// Apply LLD's duplicate-definition diagnostics and default spelling policy.
    pub lld_duplicates: bool,
    /// `--defsym alias=target` pairs: an alias names its own definition,
    /// which no `alias@@V` stands for.
    pub defsym_aliases: &'a [(String, String)],
    pub defsyms: &'a [(String, u64)],
    pub tls_candidates: &'a mut Vec<GlobalId>,
    pub positional_history: &'a mut Vec<PositionalHistory>,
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
    errors: &mut Vec<bald_args_diagnostics::ResolveError>,
) -> dynamic_defaults::Pending {
    let SymverInputs {
        storage,
        lazy_definitions,
        excluded_libraries,
        excluded_lto,
        files,
        dsos,
        needed,
        shards,
        name_hash_keys,
        version_script,
        allow_multiple_definitions,
        duplicate_warnings,
        lld_duplicates,
        defsym_aliases,
        defsyms,
        tls_candidates,
        positional_history,
    } = inputs;
    let (mut defaults, compat): (Vec<Versioned<'link>>, Vec<Versioned<'link>>) = globals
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
            let at = bald_byte_search::find(b'@', global.name())?;
            Some((GlobalId::from_usize_unchecked(index), global.name(), at, global.def, global.value, global.rank))
        })
        .partition(|&(_, name, at, ..)| name.get(at + 1) == Some(&b'@'));
    if lld_duplicates && !lazy_definitions.is_empty() {
        let mut names = FxHashMap::default();
        for &name in lazy_definitions {
            let Some(at) = name.windows(2).position(|p| p == b"@@") else { continue };
            let Some(id) = lookup_gidx(shards, name_hash_keys, &name[..at]) else { continue };
            let global = &globals[id.index()];
            if matches!(global.def, Definition::Section(_)) && !global.name().contains(&b'@') {
                names.insert(id, (name, at));
            }
        }
        for (id, (name, at)) in names {
            let name = storage.retain(name.to_vec()).as_slice();
            let global = &mut globals[id.index()];
            global.set_name(name);
            defaults.push((id, name, at, global.def, global.value, global.rank));
        }
    }
    // Build once rather than compare every version with every --defsym.
    let explicit_names: FxHashSet<&[u8]> = if defsyms.is_empty() && defsym_aliases.is_empty() {
        FxHashSet::default()
    } else {
        defsyms
            .iter()
            .map(|(name, _)| name.as_bytes())
            .chain(defsym_aliases.iter().map(|(name, _)| name.as_bytes()))
            .collect()
    };
    // DSO-only version requests are not necessarily regular-input globals.
    // Intern only demanded aliases, avoiding a second key for every default
    // version in shared libraries that have no such references.
    let mut dso_versions: FxHashSet<&[u8]> = FxHashSet::default();
    if !defaults.is_empty() {
        dso_versions.extend(
            dsos.iter()
                .flat_map(|dso| &dso.refs)
                .filter(|reference| reference.versioned)
                .map(|reference| reference.name),
        );
        dso_versions.extend(
            needed
                .iter()
                .flat_map(|dso| &dso.refs)
                .filter(|reference| reference.versioned)
                .map(|reference| reference.name),
        );
    }
    let mut aliases = Aliases::default();
    // A name has one default version: GNU ld refuses foo@@V1 beside foo@@V2.
    let mut default_of: FxHashMap<&[u8], (&[u8], u8)> = FxHashMap::default();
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
        Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => None,
    };
    if !lld_duplicates {
        defaults.sort_by_key(|entry| (std::cmp::Reverse(entry.5), order(entry.3)));
    }
    if lld_duplicates && defaults.len() > 1 {
        // LLD chooses the last default spelling, independently of the body.
        // Fold only that spelling so an earlier explicit @VER reference does
        // not accidentally acquire a definition from a discarded default.
        let mut occurrences: FxHashMap<GlobalId, (usize, usize)> = FxHashMap::default();
        for (file_index, file) in files.iter().enumerate() {
            if !file.versioned_globals {
                continue;
            }
            for (symbol_index, &id) in file_globals[file_index].iter().enumerate() {
                if !file.symbols[file.first_global + symbol_index].is_undef() {
                    occurrences.insert(id, (file_index, symbol_index));
                }
            }
        }
        defaults.sort_by_key(|entry| occurrences.get(&entry.0).copied().or_else(|| order(entry.3)));
        let mut latest: FxHashMap<&[u8], usize> = FxHashMap::default();
        let mut merged: Vec<Versioned<'link>> = Vec::with_capacity(defaults.len());
        for mut entry in defaults {
            if let Some(&index) = latest.get(&entry.1[..entry.2]) {
                aliases.merge_definition(
                    [entry.0, merged[index].0],
                    globals,
                    files,
                    allow_multiple_definitions,
                    (lld_duplicates, duplicate_warnings),
                    errors,
                );
                let global = &globals[entry.0.index()];
                (entry.3, entry.4, entry.5) = (global.def, global.value, global.rank);
                merged[index] = entry;
            } else {
                latest.insert(&entry.1[..entry.2], merged.len());
                merged.push(entry);
            }
        }
        defaults = merged;
    }
    // GNU decides whether to split the lookup key when the default is read,
    // before a later strong plain definition can replace the earlier weak one.
    // It compares symbols, not files: `as` writes `foo@@V` after the plain
    // names of the same object.
    let mut plain_positions: FxHashMap<GlobalId, (usize, usize)> = FxHashMap::default();
    if !lld_duplicates && version_script.is_some() && !defaults.is_empty() {
        for &(_, name, at, ..) in &defaults {
            if let Some(id) = lookup_gidx(shards, name_hash_keys, &name[..at])
                && let Some(position) = order(globals[id.index()].def)
            {
                plain_positions.insert(id, position);
            }
        }
        for event in positional_history.iter() {
            if let PositionalHistory::WeakDefinition { global, file } = *event
                && let Some(before) = plain_positions.get_mut(&global)
            {
                *before = (*before).min((file.index(), 0));
            }
        }
    }
    let mut split_plain = FxHashSet::default();
    // A default-version definition also satisfies unversioned references and
    // explicit requests for that same version. Preserve the definition's own
    // spelling for dynamic version metadata.
    for (canonical, name, at, mut def, mut value, mut rank) in defaults {
        let plain = lookup_gidx(shards, name_hash_keys, &name[..at]);
        let mut own_node = false;
        let split = !lld_duplicates
            && plain.is_some_and(|index| {
                let global = &globals[index.index()];
                let position = plain_positions.get(&index).copied();
                let earlier = position.is_some_and(|before| order(def).is_some_and(|after| before < after));
                // GNU keeps a weak default read after a plain definition the
                // script names in the default's node as its own, hiding the plain one.
                let weak_later = earlier
                    && rank != RANK_STRONG
                    && matches!(global.def, Definition::Section(_))
                    && definition_tls(global, files) == definition_tls(&globals[canonical.index()], files);
                (same_symbol(global.def, def) || earlier)
                    && version_script.is_some_and(|script| match script.classify(&name[..at]) {
                        None => true,
                        Some(bald_version_script::ExportVersion::Node(node)) => {
                            own_node = script.nodes[node].name() == Some((&name[at + 2..]).into());
                            !own_node || weak_later
                        }
                        Some(bald_version_script::ExportVersion::Base) => false,
                    })
            });
        if split && let Some(index) = plain {
            split_plain.insert(index);
            if own_node {
                globals[index.index()].visibility = STV_HIDDEN;
            }
        }
        let prior_default = default_of.get(&name[..at]).copied();
        if !split && prior_default.is_none_or(|(_, prior_rank)| rank > prior_rank) {
            default_of.insert(&name[..at], (name, rank));
        }
        if !split
            && rank == RANK_STRONG
            && let Some((other, RANK_STRONG)) = prior_default
            && !allow_multiple_definitions
        {
            bald_args_diagnostics::report_duplicate(
                duplicate_warnings,
                errors,
                format!(
                    "multiple definition of `{}': {} and {} are both default versions",
                    String::from_utf8_lossy(&name[..at]),
                    String::from_utf8_lossy(other),
                    String::from_utf8_lossy(name)
                ),
                lld_duplicates,
            );
        }
        let mut versioned = name.to_vec();
        versioned.remove(at);
        let explicit = lookup_gidx(shards, name_hash_keys, &versioned);
        let earlier_weak_winner = prior_default
            .filter(|&(_, winner_rank)| !lld_duplicates && rank != RANK_STRONG && winner_rank == RANK_STRONG)
            .and_then(|(winner, _)| lookup_gidx(shards, name_hash_keys, winner))
            .filter(|winner| order(def) < order(globals[winner.index()].def));
        if let Some(winner) = earlier_weak_winner {
            aliases.insert(canonical, winner, globals, files);
            globals[canonical.index()].version_alias = true;
            if let Some(explicit) = explicit
                && globals[explicit.index()].rank == RANK_UNDEF
            {
                aliases.insert(explicit, winner, globals, files);
                globals[explicit.index()].version_alias = true;
            }
            continue;
        }
        // Most versions meet only missing names or undefined references.
        // They need no definition-order or competing-body bookkeeping.
        if explicit_names.is_empty()
            && plain.is_none_or(|index| globals[index.index()].rank == RANK_UNDEF)
            && explicit.is_none_or(|index| globals[index.index()].rank == RANK_UNDEF)
        {
            if plain.is_none() {
                intern_alias(shards, name_hash_keys, &name[..at], canonical);
            }
            if explicit.is_none() && !dso_versions.is_empty() && dso_versions.contains(versioned.as_slice()) {
                intern_alias(shards, name_hash_keys, &versioned, canonical);
            }
            for index in [plain, explicit].into_iter().flatten() {
                if !lld_duplicates
                    && Some(index) == plain
                    && let Some(StrongReference::File(file)) = globals[index.index()].strong_reference()
                {
                    positional_history.push(PositionalHistory::Demand { global: index, file });
                }
                aliases.insert(index, canonical, globals, files);
                let global = &mut globals[index.index()];
                (global.def, global.value, global.rank) = (def, value, rank);
                global.version_alias = index != canonical;
            }
            continue;
        }
        let original_order = order(def);
        // A prior plain winner can keep a strong explicit version separate.
        // Weak versions installed after a weak default follow that default;
        // earlier weak explicit versions stay independent (GNU ld).
        let prior_plain = plain.is_some_and(|index| {
            let global = &globals[index.index()];
            global.rank >= rank
                && !same_symbol(global.def, def)
                && (matches!(global.def, Definition::Common { .. })
                    || order(global.def).is_some_and(|plain| original_order.is_some_and(|own| plain < own)))
        });
        let merged_explicit = if !lld_duplicates {
            explicit.filter(|&index| {
                let global = &globals[index.index()];
                global.rank != RANK_UNDEF
                    && matches!(global.def, Definition::Section(_))
                    && matches!(def, Definition::Section(_))
                    && if global.rank == rank && (rank != RANK_STRONG || allow_multiple_definitions) {
                        !order(global.def).is_some_and(|other| original_order.is_some_and(|own| other < own))
                    } else {
                        rank >= global.rank || !prior_plain
                    }
            })
        } else {
            // LLD redirects defined spellings through a declared version
            // node. Undeclared executable-only @V/@@V names stay distinct.
            explicit.filter(|&index| {
                globals[index.index()].rank != RANK_UNDEF
                    && matches!(globals[index.index()].def, Definition::Section(_))
                    && matches!(def, Definition::Section(_))
                    && version_script.is_some_and(|script| {
                        script.classify_versioned(&name[..at], &name[at + 2..], false).flatten().is_some()
                    })
            })
        };
        if let Some(index) = merged_explicit {
            aliases.merge_definition(
                [canonical, index],
                globals,
                files,
                allow_multiple_definitions,
                (lld_duplicates, duplicate_warnings),
                errors,
            );
            let global = &globals[canonical.index()];
            (def, value, rank) = (global.def, global.value, global.rank);
        }
        for alias in [&name[..at], versioned.as_slice()] {
            // GNU keeps each version's body; only unversioned lookup chooses
            // the strongest default. LLD folds the losing default into it.
            if !lld_duplicates && alias.len() == at && prior_default.is_some() {
                continue;
            }
            if alias.len() != at && merged_explicit.is_some() {
                continue;
            }
            // `--defsym foo=bar` or `foo=123` defines plain foo, which references then
            // take (GNU ld and lld), and which alone is exported as foo@@V.
            if alias.len() == at && explicit_names.contains(alias) {
                globals[canonical.index()].visibility = STV_HIDDEN;
                continue;
            }
            // GNU installs a later default version independently when the
            // earlier regular name belongs to another script scope.
            if split && alias.len() == at {
                continue;
            }
            let found = if alias.len() == at { plain } else { explicit };
            // No object names plain foo, but a shared library may: let foo
            // find foo@@V, as in GNU ld and lld.
            if found.is_none() && (alias.len() == at || !dso_versions.is_empty() && dso_versions.contains(alias)) {
                intern_alias(shards, name_hash_keys, alias, canonical);
            }
            if let Some(index) = found {
                let global = &mut globals[index.index()];
                // A plain definition that is the versioned symbol itself
                // folds into it, as in lld: only foo@@V is exported.
                let same = same_symbol(global.def, def);
                if !lld_duplicates && alias.len() == at && same && !allow_multiple_definitions {
                    bald_args_diagnostics::report_duplicate(
                        duplicate_warnings,
                        errors,
                        format!("multiple definition of `{}`", String::from_utf8_lossy(alias)),
                        false,
                    );
                }
                let mut folds = global.rank == RANK_UNDEF || same;
                // Another plain definition is a second definition of foo,
                // which foo@@V is: strong beats weak, the first of two weak
                // ones wins, and two strong ones are a duplicate (GNU ld and
                // lld). A losing foo@@V stays in the output hidden, as a
                // losing weak definition does, and its references take foo.
                if !folds
                    && alias.len() == at
                    && let (Some(plain), Some(versioned)) = (order(global.def), order(def))
                {
                    if lld_duplicates
                        && matches!(global.def, Definition::Section(_))
                        && matches!(def, Definition::Section(_))
                    {
                        aliases.merge_definition(
                            [canonical, index],
                            globals,
                            files,
                            // A plain definition assigned to V collides
                            // with another file's foo@@V (lld's postParse
                            // checks no file against itself). Other plain
                            // versions resolve under the default's lookup key
                            // without that check.
                            allow_multiple_definitions || plain.0 == versioned.0 || !version_script.is_some_and(|script| {
                                matches!(script.classify(alias), Some(bald_version_script::ExportVersion::Node(node))
                                        if script.nodes[node].name().is_some_and(|bound| bound == &name[at + 2..]))
                            }),
                            (lld_duplicates, duplicate_warnings),
                            errors,
                        );
                        let winner = &globals[canonical.index()];
                        (def, value, rank) = (winner.def, winner.value, winner.rank);
                        continue;
                    }
                    // When the default appeared first, its lookup aliases
                    // follow a later winning plain body too. An explicit
                    // version installed before the default remains separate.
                    if !lld_duplicates
                        && matches!(global.def, Definition::Section(_))
                        && original_order.is_some_and(|own| own < plain)
                    {
                        aliases.merge_definition(
                            [canonical, index],
                            globals,
                            files,
                            allow_multiple_definitions,
                            (lld_duplicates, duplicate_warnings),
                            errors,
                        );
                        let global = &globals[canonical.index()];
                        (def, value, rank) = (global.def, global.value, global.rank);
                        continue;
                    }
                    if global.rank == RANK_STRONG && rank == RANK_STRONG && !allow_multiple_definitions {
                        bald_args_diagnostics::report_duplicate(
                            duplicate_warnings,
                            errors,
                            format!(
                                "duplicate symbol: {} defined in both {} and {}",
                                String::from_utf8_lossy(name),
                                files[plain.0].name,
                                files[versioned.0].name
                            ),
                            lld_duplicates,
                        );
                    }
                    folds = rank > global.rank || (rank == global.rank && versioned < plain);
                    if !folds {
                        aliases.insert(canonical, index, globals, files);
                        globals[canonical.index()].visibility = STV_HIDDEN;
                        continue;
                    }
                }
                if folds {
                    if !lld_duplicates
                        && alias.len() == at
                        && let Some(StrongReference::File(file)) = global.strong_reference()
                    {
                        // Folding lookup identity must preserve a demand that
                        // retained an intervening library before this default.
                        positional_history.push(PositionalHistory::Demand { global: index, file });
                    }
                    aliases.insert(index, canonical, globals, files);
                    let global = &mut globals[index.index()];
                    global.def = def;
                    global.value = value;
                    global.rank = rank;
                    global.version_alias = index != canonical;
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
        if lld_duplicates && explicit_names.contains(base) {
            continue;
        }
        let Some(index) = lookup_gidx(shards, name_hash_keys, base) else {
            continue;
        };
        let global = &mut globals[index.index()];
        // A foo that is only foo@@V's other spelling is not plain foo.
        if global.rank == RANK_UNDEF && !explicit_names.contains(base)
            || aliases.targets.contains_key(&index)
            || global.name() != base
        {
            continue;
        }
        let folds = if lld_duplicates {
            // LLD combines only Defined symbols with a non-default version.
            // COMMON is a distinct allocation, and excluded archive winners
            // receive the local version before version-script matching.
            let defined =
                matches!(global.def, Definition::Section(_) | Definition::Absolute { .. } | Definition::LinkerDefined)
                    && matches!(def, Definition::Section(_) | Definition::Absolute { .. } | Definition::LinkerDefined);
            let excluded = excluded_lto.is_some_and(|names| names.contains(base))
                || match global.def {
                    Definition::Section(symbol) => {
                        let file = files[symbol.file.index()];
                        bald_input_origin::archive_member_is_excluded(
                            file.name,
                            file.origin.archive_name_len(),
                            excluded_libraries,
                            true,
                        )
                    }
                    Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => false,
                };
            defined
                && match version_script.filter(|_| !excluded).and_then(|script| match script.classify(base) {
                    Some(bald_version_script::ExportVersion::Node(node)) => script.nodes[node].name(),
                    _ => None,
                }) {
                    Some(bound) => bound == version,
                    None => same_symbol(global.def, def),
                }
        } else {
            !explicit_names.contains(base) && same_symbol(global.def, def)
        };
        if folds {
            aliases.insert(index, canonical, globals, files);
            let global = &mut globals[index.index()];
            global.def = def;
            global.value = value;
            global.rank = rank;
            global.version_alias = index != canonical;
        } else if !lld_duplicates
            && !split_plain.contains(&index)
            && version_script.is_some_and(|script| {
                script
                    .exact_global_node(base)
                    .is_some_and(|node| script.nodes[node].name().map(|name| name.as_ref()) == Some(version))
            })
        {
            global.visibility = STV_HIDDEN;
        }
    }
    let dynamic_defaults = if !lld_duplicates || !explicit_names.is_empty() {
        fold_undefined_versions(
            globals,
            &mut aliases,
            UndefinedVersionInputs {
                files,
                dsos,
                shards,
                name_hash_keys,
                version_script,
                lld_duplicates,
                explicit_names: &explicit_names,
                positional_history,
            },
        )
    } else {
        dynamic_defaults::Pending::default()
    };
    aliases.apply(globals, file_globals, tls_candidates, files);
    dynamic_defaults
}

struct UndefinedVersionInputs<'a, 'link> {
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    shards: &'a mut NameIndex<'link>,
    name_hash_keys: &'a NameHashKeys,
    version_script: Option<&'a VersionScript>,
    lld_duplicates: bool,
    explicit_names: &'a FxHashSet<&'a [u8]>,
    positional_history: &'a mut Vec<PositionalHistory>,
}

// Separate this walk from definition folding so its common skip loop
// need not carry the much larger pass's live values.
#[inline(never)]
fn fold_undefined_versions<'link>(
    globals: &mut [Global<'link>],
    aliases: &mut Aliases,
    inputs: UndefinedVersionInputs<'_, 'link>,
) -> dynamic_defaults::Pending {
    let UndefinedVersionInputs {
        files,
        dsos,
        shards,
        name_hash_keys,
        version_script,
        lld_duplicates,
        explicit_names,
        positional_history,
    } = inputs;
    let mut dynamic_defaults = dynamic_defaults::Pending::default();
    for source in 0..globals.len() {
        if globals[source].rank != RANK_UNDEF && !matches!(globals[source].def, Definition::Dynamic { .. }) {
            continue;
        }
        let name = globals[source].name();
        let Some(at) = bald_byte_search::find(b'@', name) else {
            continue;
        };
        let base = &name[..at];
        let Some(target) = lookup_gidx(shards, name_hash_keys, base) else {
            continue;
        };
        let assigned =
            explicit_names.contains(base) || matches!(globals[target.index()].def, Definition::LinkerDefined);
        if !lld_duplicates
            && !assigned
            && version_script.is_some_and(|script| {
                matches!(script.classify(base), Some(bald_version_script::ExportVersion::Node(_)))
            })
        {
            continue;
        }
        // A regular plain definition can override a DSO's default; the
        // provider check below keeps non-default requests independent.
        // An unresolved plain spelling has not chosen a version. Folding
        // it here would let another library's default answer name@VER.
        if !assigned
            && !matches!(
                globals[target.index()].def,
                Definition::Section(_) | Definition::Common { .. } | Definition::Absolute { .. }
            )
        {
            if !lld_duplicates {
                // Keep the spellings independent until their actual DSO
                // providers have been selected by undefined classification.
                dynamic_defaults.0.push((GlobalId::from_usize_unchecked(source), target));
            }
            continue;
        }
        if !assigned && (lld_duplicates || matches!(globals[target.index()].visibility, 1 | 2)) {
            continue;
        }
        // Only the first provider matters, and only its default version
        // redirects through the regular plain-name definition.
        let default = dsos
            .iter()
            .find_map(|dso| {
                let versioned = dso.definition(name)?;
                Some(
                    dso.definition(base)
                        .is_some_and(|plain| plain.version == versioned.version && plain.value == versioned.value),
                )
            })
            .unwrap_or(false);
        if default || explicit_names.contains(base) || lld_duplicates && assigned {
            let source = GlobalId::from_usize_unchecked(source);
            if let Some(reference) = globals[source.index()].strong_ref() {
                if !lld_duplicates && let StrongReference::File(file) = reference {
                    // Keep the original versioned demand before a later
                    // regular winner redirects its relocations to plain.
                    positional_history.push(PositionalHistory::Demand { global: source, file });
                }
                globals[target.index()].set_strong_ref(Some(reference));
                if let Definition::Dynamic { weak, .. } = &mut globals[target.index()].def {
                    *weak = false;
                }
            }
            globals[source.index()].set_strong_ref(None);
            aliases.insert(source, target, globals, files);
            globals[source.index()].version_alias = true;
            intern_alias(shards, name_hash_keys, name, target);
        }
    }
    dynamic_defaults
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
                    && file
                        .sym_real_section(r.sym.index())
                        .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0));
            if is_tls { TLS_REFERENCE } else { TLS_PLAIN_REFERENCE }
        }
        Definition::Common { .. } | Definition::Absolute { .. } => TLS_PLAIN_REFERENCE,
        Definition::LinkerDefined
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => 0,
    }
}

impl Aliases {
    /// Resolve two definitions sharing the default's lookup aliases, while
    /// retaining the default export spelling and both original constraints.
    fn merge_definition(
        &mut self,
        [canonical, explicit]: [GlobalId; 2],
        globals: &mut [Global<'_>],
        files: &[FileRef<'_>],
        allow_multiple: bool,
        (lld_duplicates, duplicate_warnings): (bool, Option<&bald_args_diagnostics::Diagnostics>),
        errors: &mut Vec<bald_args_diagnostics::ResolveError>,
    ) {
        let a = &globals[canonical.index()];
        let b = &globals[explicit.index()];
        let (Definition::Section(first), Definition::Section(second)) = (a.def, b.def) else {
            return;
        };
        let same = first.file == second.file
            && files[first.file.index()].sym_real_section(first.sym.index()).is_some()
            && files[first.file.index()].sym_real_section(first.sym.index())
                == files[second.file.index()].sym_real_section(second.sym.index())
            && files[first.file.index()].symbols[first.sym.index()].st_value
                == files[second.file.index()].symbols[second.sym.index()].st_value;
        if a.rank == RANK_STRONG && b.rank == RANK_STRONG && !same && !allow_multiple {
            bald_args_diagnostics::report_duplicate(
                duplicate_warnings,
                errors,
                format!(
                    "duplicate symbol: {} defined in both {} and {}",
                    String::from_utf8_lossy(a.name()),
                    files[first.file.index()].name,
                    files[second.file.index()].name,
                ),
                lld_duplicates,
            );
        }
        let variant_cc = a.variant_cc || b.variant_cc;
        let other_wins = b.rank > a.rank
            || (!(lld_duplicates
                && a.name().windows(2).any(|w| w == b"@@")
                && b.name().contains(&b'@')
                && !b.name().windows(2).any(|w| w == b"@@"))
                && b.rank == a.rank
                && (second.file.index(), second.sym.index()) < (first.file.index(), first.sym.index()));
        // Capture both original addressing models before replacing a body:
        // non-TLS definitions normally carry no TLS bookkeeping bit at all.
        let original_tls = if (a.tls | b.tls) & TLS_REFERENCE != 0 { a.tls | definition_tls(a, files) } else { a.tls };
        self.insert(explicit, canonical, globals, files);
        globals[canonical.index()].tls = original_tls;
        globals[canonical.index()].variant_cc = variant_cc;
        if other_wins {
            let other = &globals[explicit.index()];
            let (def, value, rank) = (other.def, other.value, other.rank);
            let global = &mut globals[canonical.index()];
            (global.def, global.value, global.rank) = (def, value, rank);
        }
        let global = &globals[canonical.index()];
        let (def, value, rank) = (global.def, global.value, global.rank);
        let global = &mut globals[explicit.index()];
        (global.def, global.value, global.rank) = (def, value, rank);
        global.version_alias = explicit != canonical;
    }

    /// Follow genuine lookup aliases, stopping at a retained definition even
    /// when its own input references were redirected to a different body.
    fn identity_target(&self, globals: &[Global<'_>], mut id: GlobalId) -> GlobalId {
        while globals[id.index()].version_alias {
            let Some(&target) = self.targets.get(&id) else {
                break;
            };
            id = target;
        }
        id
    }

    fn insert(&mut self, source: GlobalId, target: GlobalId, globals: &[Global<'_>], files: &[FileRef<'_>]) {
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
            self.constraints.push(Constraint { source, visibility: global.visibility, tls });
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
            for constraint in &self.constraints {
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
                        global.visibility = merge_visibility(global.visibility, constraint.visibility);
                        let Some(&next) = self.targets.get(&target) else {
                            break;
                        };
                        target = next;
                    }
                }
            }
        }
        // The winner can have changed after an alias was first folded. Keep
        // by-name lookup and export metadata consistent with relocation IDs.
        for (&source, &target) in &self.targets {
            if !globals[source.index()].version_alias {
                continue;
            }
            let target = self.identity_target(globals, target);
            let global = &globals[target.index()];
            let (def, value, rank, visibility, tls) =
                (global.def, global.value, global.rank, global.visibility, global.tls);
            let variant_cc = global.variant_cc;
            let alias = &mut globals[source.index()];
            alias.variant_cc |= variant_cc;
            (alias.def, alias.value, alias.rank, alias.visibility, alias.tls) = (def, value, rank, visibility, tls);
        }
        for id in tls_candidates.iter_mut() {
            if let Some(&target) = self.targets.get(id) {
                *id = self.identity_target(globals, target);
            }
        }
        file_globals.par_iter_mut().for_each(|indices| {
            for index in indices.iter_mut() {
                if let Some(&canonical) = self.targets.get(index) {
                    *index = self.identity_target(globals, canonical);
                }
            }
        });
    }
}

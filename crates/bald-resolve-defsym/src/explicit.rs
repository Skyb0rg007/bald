//! Definitions supplied by scripts, --defsym and --just-symbols.
use bald_elf_types::STT_TLS;
use bald_input_name::NameHashKeys;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_resolve_types::{
    Definition, Global, ProvideActivation, RANK_STRONG, RANK_UNDEF, NameIndex, intern_extra, lookup_gidx, tls_mismatch,
};
use bald_script_gc_roots::ScriptReads;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::{FxHashMap, FxHashSet};

/// Conditional-definition activation is separate from a name's final value.
pub struct Injected<'link> {
    pub originals: FxHashMap<GlobalId, Definition>,
    pub provides: ProvideActivation<'link>,
}

/// Preserve PROVIDE demand before unconditional assignments create names.
fn capture_provides<'a, 'link: 'a>(
    inputs: &Inputs<'a, 'link>,
    globals: &[Global<'link>],
    shards: &NameIndex<'_>,
    keys: &NameHashKeys,
) -> Option<FxHashSet<&'a [u8]>> {
    if !inputs.lld || inputs.script_reads.provides.is_empty() {
        return None;
    }
    let mut blocked = FxHashSet::default();
    let mut work = inputs.script_reads.always.clone();
    work.extend(inputs.undefined.iter().map(|name| name.as_bytes()));
    let provided_names: FxHashSet<_> = inputs.script_reads.provides.iter().map(|(name, _)| *name).collect();
    let lazy: FxHashSet<_> =
        inputs.lazy_definitions.iter().copied().filter(|name| provided_names.contains(name)).collect();
    // A default-version definition also defines its unversioned lookup name.
    // Build this index once, rather than scanning globals per PROVIDE.
    let versioned = inputs.files.iter().any(|file| file.versioned_globals);
    let defaults: FxHashSet<_> = globals
        .iter()
        .take(if versioned { globals.len() } else { 0 })
        .filter(|g| g.rank != RANK_UNDEF)
        .map(|g| g.name())
        .chain(inputs.just_symbols.0.iter().map(|symbol| symbol.name.as_slice()))
        .filter_map(|name| name.windows(2).position(|w| w == b"@@").map(|at| &name[..at]))
        .filter(|name| provided_names.contains(name))
        .collect();
    for &(name, _) in &inputs.script_reads.provides {
        let global = lookup_gidx(shards, keys, name).map(|index| &globals[index.index()]);
        if defaults.contains(name)
            || global.is_some_and(|global| global.rank != RANK_UNDEF)
            || inputs.just_symbols.0.iter().any(|symbol| symbol.name == name)
        {
            blocked.insert(name);
        } else if lazy.contains(name)
            || global.is_some()
            || inputs.dsos.iter().any(|dso| {
                dso.defs.contains_key(name)
                    || dso.refs.iter().any(|reference| {
                        reference.kind != bald_dynamic::DsoRefKind::Needed
                            && !reference.versioned
                            && reference.name == name
                    })
            })
        {
            work.push(name);
        }
    }
    // The common unused-PROVIDE case needs no expression graph or name copies.
    if work.is_empty() {
        return None;
    }
    let mut expressions: FxHashMap<&[u8], &[&[u8]]> = FxHashMap::default();
    let mut duplicates: FxHashMap<&[u8], Vec<&[&[u8]]>> = FxHashMap::default();
    for (name, reads) in &inputs.script_reads.provides {
        match expressions.entry(name) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(reads);
            }
            std::collections::hash_map::Entry::Occupied(_) => {
                duplicates.entry(name).or_default().push(reads);
            }
        }
    }
    let mut active = FxHashSet::default();
    while let Some(name) = work.pop() {
        if !blocked.contains(name)
            && let Some(reads) = expressions.get(name)
            && active.insert(name)
        {
            work.extend(*reads);
            if let Some(duplicates) = duplicates.get(name) {
                for reads in duplicates {
                    work.extend(*reads);
                }
            }
        }
    }
    (!active.is_empty()).then_some(active)
}

#[derive(Clone, Copy)]
pub struct Inputs<'a, 'link> {
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub storage: &'link LinkStorage,
    pub lazy_definitions: &'a [&'a [u8]],
    pub defsyms: &'a [(String, u64)],
    pub aliases: &'a [(String, String)],
    pub just_symbols: (&'a [crate::JustSymbol], bool),
    pub files: &'a [FileRef<'link>],
    pub script_symbols: &'a [(&'a [u8], bool, bool)],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub script_reads: &'a ScriptReads<'a>,
    pub undefined: &'a [bald_script_name::Name],
    pub version_nodes: &'a [bald_version_script::VersionNode],
    pub lld: bool,
}
/// GNU conditional defaults also see references pinned to a provider's default.
fn intern_default_provide_demand<'link>(
    inputs: &Inputs<'_, 'link>,
    shards: &mut NameIndex<'_>,
    globals: &mut Vec<Global<'link>>,
    keys: &NameHashKeys,
) {
    if inputs.lld || inputs.script_symbols.is_empty() || !inputs.files.iter().any(|file| file.versioned_globals) {
        return;
    }
    let providers = inputs.dsos.iter().chain(inputs.needed);
    let Some(_) = providers.clone().next() else { return };
    let queried: FxHashSet<_> = inputs
        .script_symbols
        .iter()
        .filter_map(|(name, provide, _)| provide.then_some(*name))
        .filter(|name| lookup_gidx(shards, keys, name).is_none())
        .collect();
    if queried.is_empty() {
        return;
    }
    let mut demanded = Vec::new();
    for global in globals.iter().filter(|global| global.rank == RANK_UNDEF) {
        let Some(at) = global.name().iter().position(|&byte| byte == b'@') else {
            continue;
        };
        let base = &global.name()[..at];
        if !queried.contains(base) {
            continue;
        }
        let default = providers
            .clone()
            .find_map(|dso| {
                let versioned = dso.definition(global.name())?;
                Some(
                    dso.definition(base)
                        .is_some_and(|plain| plain.version == versioned.version && plain.value == versioned.value),
                )
            })
            .unwrap_or(false);
        if default {
            demanded.push((base, global.strong_ref()));
        }
    }
    inputs.storage.with_arena(|arena| {
        for (name, reference) in demanded {
            let id = intern_extra(shards, globals, keys, arena.aligned_copy(name));
            if reference.is_some() {
                globals[id.index()].set_strong_ref(reference);
            }
        }
    });
}

/// Install non-object definitions before classifying undefined names.
pub fn inject<'link>(
    shards: &mut NameIndex<'_>,
    globals: &mut Vec<Global<'link>>,
    name_hash_keys: &NameHashKeys,
    inputs: Inputs<'_, 'link>,
    errors: &mut Vec<bald_args_diagnostics::ResolveError>,
    tls_candidates: &mut Vec<GlobalId>,
) -> Injected<'link> {
    if inputs.defsyms.is_empty()
        && inputs.aliases.is_empty()
        && inputs.script_reads.always.is_empty()
        && inputs.just_symbols.0.is_empty()
        && inputs.script_symbols.is_empty()
        && inputs.script_reads.provides.is_empty()
        && inputs.undefined.is_empty()
        && inputs.version_nodes.is_empty()
    {
        return Injected { originals: FxHashMap::default(), provides: ProvideActivation::Resolved };
    }
    intern_default_provide_demand(&inputs, shards, globals, name_hash_keys);
    let provides = capture_provides(&inputs, globals, shards, name_hash_keys);
    let mut originals = FxHashMap::default();
    inputs.storage.with_arena(|arena| {
        // Capture displaced DSO metadata before installing assignments. Walk only
        // the sparse assignment names, never the full global table.
        for (name, conditional) in inputs
            .defsyms
            .iter()
            .map(|(name, _)| (name.as_bytes(), false))
            .chain(inputs.aliases.iter().map(|(name, _)| (name.as_bytes(), false)))
            .chain(inputs.script_symbols.iter().map(|(name, provide, _)| (*name, *provide)))
        {
            if conditional && !inputs.lld && lookup_gidx(shards, name_hash_keys, name).is_none() {
                continue;
            }
            if !conditional
                && let Some(index) = lookup_gidx(shards, name_hash_keys, name)
                && matches!(globals[index.index()].def, Definition::Common { .. })
            {
                originals.entry(index).or_insert(globals[index.index()].def);
            }
            if let Some((provider, symbol)) =
                inputs.dsos.iter().enumerate().find_map(|(i, dso)| dso.defs.get(name).map(|symbol| (i, symbol)))
            {
                let index = intern_extra(shards, globals, name_hash_keys, arena.aligned_copy(name));
                if globals[index.index()].rank != RANK_UNDEF {
                    continue;
                }
                originals.insert(
                    index,
                    Definition::Dynamic {
                        source: bald_resolve_types::DynamicSource::provider(
                            bald_input_types::DsoId::from_usize_unchecked(provider),
                        ),
                        sym_type: symbol.import_type(),
                        size: symbol.size,
                        weak: false,
                    },
                );
            }
        }
        // Version folding must classify synthetic plain names before their
        // alias bodies are assigned in the later value pass.
        for (name, _) in inputs.aliases {
            intern_extra(shards, globals, name_hash_keys, arena.aligned_copy(name.as_bytes()));
        }
        for (name, value) in inputs.defsyms {
            if name == "." {
                continue;
            }
            let name = arena.aligned_copy(name.as_bytes());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            global.def = Definition::Absolute { value: *value, size: 0, sym_type: 0, version_name: false };
            global.value = SymbolValue::resolved(*value);
            global.rank = RANK_STRONG;
        }
        let (just_symbols, gnu) = inputs.just_symbols;
        for symbol in just_symbols {
            let name = arena.aligned_copy(&symbol.name);
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            let files = inputs.files;
            if let Some(message) = crate::bind_just_symbol(global, symbol, files, gnu) {
                bald_args_diagnostics::report_duplicate(inputs.duplicate_warnings, errors, message, inputs.lld);
            }
            if let Definition::Absolute { sym_type, .. } = global.def
                && tls_mismatch(global.tls, sym_type == STT_TLS)
            {
                tls_candidates.push(index);
            }
        }
        crate::version_nodes(
            arena,
            name_hash_keys,
            shards,
            globals,
            inputs.version_nodes,
            (inputs.files, inputs.duplicate_warnings),
            errors,
        );
        crate::force_names(arena, shards, globals, name_hash_keys, inputs.undefined);

        let mut taken = FxHashSet::default();
        for &(name, provide, _hidden) in inputs.script_symbols {
            if provide {
                if inputs.lld && !provides.as_ref().is_some_and(|names| names.contains(name)) {
                    continue;
                }
                if lookup_gidx(shards, name_hash_keys, name).is_none()
                    && inputs.dsos.iter().chain(inputs.needed).any(|d| {
                        inputs.lld && d.defs.contains_key(name)
                            || d.refs
                                .iter()
                                .any(|r| r.kind != bald_dynamic::DsoRefKind::Needed && !r.versioned && r.name == name)
                    })
                {
                    intern_extra(shards, globals, name_hash_keys, arena.aligned_copy(name));
                }
                let Some(index) = lookup_gidx(shards, name_hash_keys, name) else {
                    continue;
                };
                let global = &mut globals[index.index()];
                if global.rank == RANK_UNDEF {
                    global.def = Definition::LinkerDefined;
                    global.rank = RANK_STRONG;
                    // A script definition keeps its declaration's visibility;
                    // start/stop policy applies only to automatic markers.
                    taken.insert(name);
                }
            } else {
                let name = arena.aligned_copy(name);
                let index = intern_extra(shards, globals, name_hash_keys, name);
                let global = &mut globals[index.index()];
                if !matches!(global.def, Definition::LinkerDefined | Definition::WeakUndef | Definition::DeferredUndef)
                {
                    originals.entry(index).or_insert(global.def);
                }
                global.def = Definition::LinkerDefined;
                global.rank = RANK_STRONG;
            }
        }
        let mut assigned = FxHashSet::default();
        if inputs.lld {
            // The captured demand closure also reaches PROVIDEs behind a name
            // subsequently overwritten by an unconditional script assignment.
            for name in provides.as_ref().into_iter().flat_map(|names| names.iter()) {
                if lookup_gidx(shards, name_hash_keys, name)
                    .is_some_and(|index| globals[index.index()].rank != RANK_UNDEF)
                {
                    continue;
                }
                let index = intern_extra(shards, globals, name_hash_keys, arena.aligned_copy(name));
                let global = &mut globals[index.index()];
                global.def = Definition::LinkerDefined;
                global.rank = RANK_STRONG;
                taken.insert(name);
            }
        } else {
            // Take up PROVIDEs transitively read by the script.
            let reads = inputs.script_reads;
            let mut work: Vec<&[u8]> = reads.always.clone();
            for (name, read) in &reads.provides {
                if taken.contains(name) {
                    work.extend(read);
                }
            }
            assigned.extend(inputs.script_symbols.iter().filter(|(_, provide, _)| !provide).map(|(name, ..)| *name));
            while let Some(name) = work.pop() {
                if taken.contains(name)
                    || assigned.contains(name)
                    || !reads.provides.iter().any(|(n, _)| *n == name)
                    || lookup_gidx(shards, name_hash_keys, name)
                        .is_some_and(|index| globals[index.index()].rank != RANK_UNDEF)
                {
                    continue;
                }
                let interned = arena.aligned_copy(name);
                let index = intern_extra(shards, globals, name_hash_keys, interned);
                let global = &mut globals[index.index()];
                global.def = Definition::LinkerDefined;
                global.rank = RANK_STRONG;
                taken.insert(name);
                for (n, read) in &reads.provides {
                    if *n == name {
                        work.extend(read);
                    }
                }
            }
        }
        // LLD expression reads are regular uses for as-needed selection,
        // even when every object reference to the operand is weak.
        if inputs.lld && !inputs.dsos.is_empty() {
            let reads = inputs
                .script_reads
                .always
                .iter()
                .copied()
                .chain(
                    inputs
                        .script_reads
                        .provides
                        .iter()
                        .filter(|(name, _)| taken.contains(name))
                        .flat_map(|(_, reads)| reads.iter().copied()),
                )
                .chain(inputs.aliases.iter().map(|(_, target)| target.as_bytes()));
            for name in reads {
                let existing = lookup_gidx(shards, name_hash_keys, name);
                if existing.is_some_and(|index| {
                    !matches!(
                        globals[index.index()].def,
                        Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }
                    )
                }) || !inputs.dsos.iter().any(|dso| dso.defs.contains_key(name))
                {
                    continue;
                }
                let index =
                    existing.unwrap_or_else(|| intern_extra(shards, globals, name_hash_keys, arena.aligned_copy(name)));
                let global = &mut globals[index.index()];
                if !matches!(global.strong_ref(), Some(bald_resolve_types::StrongReference::File(_))) {
                    global.set_strong_ref(Some(bald_resolve_types::StrongReference::Expression));
                }
                if let Definition::Dynamic { weak, .. } = &mut global.def {
                    *weak = false;
                }
            }
        }

        // Inspect the syntax once before growing the existing value-pass set.
        // Keep lookahead bookkeeping out of the per-assignment visibility loop.
        let script = inputs.script.filter(|script| hidden_provides(Some(*script)).next().is_some());
        if script.is_some() {
            assigned.extend(
                inputs
                    .script_symbols
                    .iter()
                    .filter(|(_, provide, hidden)| *provide && !*hidden)
                    .map(|(name, ..)| *name),
            );
        }
        let hidden_provides =
            hidden_provides(script.filter(|_| !assigned.is_empty())).filter(|&(name, _, _)| assigned.contains(name));
        for (name, provide, hidden) in inputs.script_symbols.iter().copied().chain(hidden_provides) {
            if hidden
                && let Some(index) = lookup_gidx(shards, name_hash_keys, name)
                && (!provide
                    || taken.contains(name)
                    || inputs.lld && provides.as_ref().is_some_and(|names| names.contains(name))
                    || !inputs.lld && globals[index.index()].rank != RANK_UNDEF)
            {
                let visibility = &mut globals[index.index()].visibility;
                *visibility = if *visibility == 0 { 2 } else { (*visibility).min(2) };
            }
        }
    });
    let mut decisions = FxHashMap::default();
    if !inputs.lld {
        for (name, _) in &inputs.script_reads.provides {
            if let Some(index) = lookup_gidx(shards, name_hash_keys, name)
                && originals.get(&index).is_some_and(|definition| {
                    matches!(
                        definition,
                        Definition::Section(_) | Definition::Common { .. } | Definition::Absolute { .. }
                    )
                })
            {
                decisions.insert(globals[index.index()].name(), false);
            }
        }
    }
    if inputs.lld && !inputs.script_reads.provides.is_empty() {
        let overwritten = inputs
            .script_symbols
            .iter()
            .filter(|(_, provide, _)| !provide)
            .map(|(name, ..)| *name)
            .chain(inputs.defsyms.iter().map(|(name, _)| name.as_bytes()))
            .chain(inputs.aliases.iter().map(|(name, _)| name.as_bytes()));
        for name in overwritten {
            if inputs.script_reads.provides.iter().any(|(provided, _)| *provided == name)
                && let Some(index) = lookup_gidx(shards, name_hash_keys, name)
            {
                decisions
                    .insert(globals[index.index()].name(), provides.as_ref().is_some_and(|names| names.contains(name)));
            }
        }
    }
    // GNU final passes see library demand too. Retain it separately from
    // expression-only demand without growing the hot global-symbol record.
    if !inputs.lld && !inputs.script_reads.provides.is_empty() && (!inputs.dsos.is_empty() || !inputs.needed.is_empty())
    {
        let queried: FxHashSet<_> = inputs
            .script_reads
            .provides
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| {
                lookup_gidx(shards, name_hash_keys, name).is_some_and(|index| {
                    let g = &globals[index.index()];
                    matches!(g.def, Definition::LinkerDefined)
                        && !matches!(
                            g.strong_ref(),
                            Some(
                                bald_resolve_types::StrongReference::File(_)
                                    | bald_resolve_types::StrongReference::Forced
                            )
                        )
                })
            })
            .collect();
        let mut remember = |name: &[u8]| {
            if let Some(index) = lookup_gidx(shards, name_hash_keys, name) {
                decisions.insert(globals[index.index()].name(), true);
            }
        };
        for dso in inputs.dsos.iter().chain(inputs.needed).filter(|_| !queried.is_empty()) {
            for reference in &dso.refs {
                if reference.kind != bald_dynamic::DsoRefKind::Needed && queried.contains(reference.name) {
                    remember(reference.name);
                }
            }
        }
    }
    let provides = if !inputs.lld {
        if decisions.is_empty() {
            ProvideActivation::Resolved
        } else {
            ProvideActivation::Overrides(Box::new(decisions))
        }
    } else if inputs.script_reads.provides.is_empty() {
        ProvideActivation::Resolved
    } else if provides.is_none() {
        ProvideActivation::Inactive
    } else if decisions.is_empty() {
        ProvideActivation::Resolved
    } else {
        ProvideActivation::Overrides(Box::new(decisions))
    };
    Injected { originals, provides }
}

/// Raw hidden nodes, including PROVIDEs ignored by effective value selection.
#[inline(always)]
fn hidden_provides(script: Option<&Sections>) -> impl Iterator<Item = (&[u8], bool, bool)> {
    script.into_iter().flat_map(|script| {
        script
            .commands()
            .iter()
            .flat_map(|command| {
                let (top, body): (Option<_>, &[SecCommand]) = match command {
                    Command::Assign(a) => (Some(a), &[]),
                    Command::Output(output) => (None, &output.body),
                    Command::Discard(_) | Command::Assert(..) => (None, &[]),
                };
                top.into_iter().chain(body.iter().filter_map(SecCommand::assign))
            })
            .filter(|a| a.provide && a.hidden && !a.is_dot())
            .map(|a| (a.name.as_bytes(), true, true))
    })
}

//! Parallel final ELF symbol resolution.
use anyhow::{Context, Result, bail};
use bald_args_elf::{UndefAction, Unresolved};
use bald_elf_types::{Arch, STT_TLS};
use bald_input_name::NameHashKeys;
use bald_input_storage::LinkStorage;
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, SymbolValue};
use bald_parallel_write::UninitVec;
use bald_resolve_section_names as section_names;
use bald_resolve_section_names::alloc_output_names;
use bald_resolve_shard_state::{JustSymbols, MergedResolution, ShardOut, UndefinedClassification};
use bald_resolve_shards::ResolveMid;
use bald_resolve_types::{
    Definition, DynamicSource, Global, NSHARDS, PositionalHistory, RANK_STRONG, RANK_UNDEF,
    Resolution, Shard, StrongReference, defines_reserved, intern_extra, lookup_gidx,
    phys_start_stop_target, start_stop_spells, start_stop_suffix, start_stop_target, tls_mismatch,
    visibility_name,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
/// Inputs consumed by the merge-and-classify tail of symbol resolution.
#[derive(Clone, Copy)]
pub struct ResolveInputs<'a, 'link> {
    /// Plain-name version bindings, for folding `foo` into `foo@V`.
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub shared: bool,
    pub dynamic: bool,
    pub pic: bool,
    pub relocatable: bool,
    /// Commons get their slots in this link (`-d` under `-r`).
    pub allocate_common: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub undefined: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub no_undefined: bool,
    pub unresolved: Unresolved,
    pub undef_action: UndefAction,
    pub symbols: bald_args_elf::SymbolPolicy,
    /// Borrowed `--just-symbols` addresses and GNU collision policy.
    pub just_symbols: JustSymbols<'a>,
    /// Names assigned by a linker script: `(name, PROVIDE, HIDDEN)`.
    pub script_symbols: &'a [(&'a [u8], bool, bool)],
    pub script_reads: &'a ScriptReads<'a>,
    /// `--physical-image-base` defines `__phys_start_X`/`__phys_stop_X`.
    pub phys_start_stop: bool,
    pub allow_multiple_definitions: bool,
    pub lld_duplicates: bool,
    /// No replacing SECTIONS script: define the standard image bounds.
    pub standard_symbols: bool,
}
#[derive(Clone, Copy)]
struct ExplicitDefinitionInputs<'a, 'link> {
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    storage: &'link LinkStorage,
    defsyms: &'a [(String, u64)],
    just_symbols: JustSymbols<'a>,
    files: &'a [FileRef<'link>],
    script_symbols: &'a [(&'a [u8], bool, bool)],
    script_reads: &'a ScriptReads<'a>,
    undefined: &'a [bald_script_name::Name],
    version_nodes: &'a [bald_version_script::VersionNode],
    marker_visibility: Option<u8>,
}
/// Script expression reads are references that take up `PROVIDE` definitions.
#[derive(Default)]
pub struct ScriptReads<'a> {
    /// Read wherever the script stands: an assignment, a data command, an address.
    pub always: Vec<&'a [u8]>,
    /// Read by a `PROVIDE(name = ...)`, which only counts once that
    /// `PROVIDE` is itself taken up.
    pub provides: Vec<(&'a [u8], Vec<&'a [u8]>)>,
}
#[derive(Clone, Copy)]
struct UndefinedBindingInputs<'a, 'link> {
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    shared: bool,
    dynamic: bool,
    pic: bool,
    relocatable: bool,
    no_undefined: bool,
    unresolved: Unresolved,
    undef_action: UndefAction,
    symbols: bald_args_elf::SymbolPolicy,
    phys_start_stop: bool,
    standard_symbols: bool,
}
#[derive(Clone, Copy)]
pub struct UndefinedDiagnosticInputs<'a, 'link> {
    pub script: Option<&'a bald_script_sections::Sections>,
    pub discarded: &'a [Option<Vec<bool>>],
    pub files: &'a [FileRef<'link>],
    pub unresolved: Unresolved,
    pub undef_action: UndefAction,
    pub ignore_unresolved: &'a [String],
    /// `--require-defined` names; a forced reference outside this list is a
    /// plain `-u`, which may stay undefined.
    pub require_defined: &'a [String],
    /// A shared library (not `-r`) cannot import an unprovided
    /// `name@VERSION`, so no unresolved-symbols policy waives it.
    pub shared: bool,
    pub no_undefined: bool,
    /// ld.lld's personality: a symbol named only by R_*_NONE is no reference.
    pub ld_lld: bool,
    pub debug: bald_layout_bin_names::DebugOutput,
}
/// Concatenate the shard-local tables and rebase every encoded global index.
fn merge_mid<'link>(mid: ResolveMid<'link>, spare: usize) -> Result<MergedResolution<'link>> {
    let ResolveMid {
        name_hash_keys,
        shard_out,
        mut file_globals,
        mut errors,
    } = mid;
    // This may conservatively remain true when a later strong definition overrides every COMMON, which is harmless.
    let has_common = shard_out.iter().any(|out| out.saw_common);
    let mut shard_base = [0u32; NSHARDS];
    let mut acc = 0u32;
    for (shard, out) in shard_out.iter().enumerate() {
        shard_base[shard] = acc;
        acc = u32::try_from(out.globals.len())
            .ok()
            .and_then(|len| acc.checked_add(len))
            .context("global-symbol count exceeds u32")?;
    }
    let mut globals = UninitVec::<Global<'link>>::with_spare(acc as usize, spare);
    let globals_out = globals.writer();
    let merged_shards = shard_out
        .into_par_iter()
        .enumerate()
        .map(|(shard, out)| {
            let base = shard_base[shard];
            let ShardOut {
                mut map,
                globals: mut shard_globals,
                errors,
                saw_common: _,
                positional_history,
                undefined,
                tls_candidates,
            } = out;
            // SAFETY: this shard owns [base, base + len), every Global is moved exactly once, and the source is forgotten before drop.
            unsafe {
                globals_out.copy_from_nonoverlapping(
                    base as usize,
                    shard_globals.as_ptr(),
                    shard_globals.len(),
                );
                shard_globals.set_len(0);
            }
            for entry in map.iter_mut() {
                entry.rebase(base);
            }
            let positional_history: Vec<PositionalHistory> = positional_history
                .into_iter()
                .map(|history| history.rebase(base))
                .collect();
            let rebase = |locals: Vec<u32>| -> Vec<GlobalId> {
                (locals.into_iter())
                    .map(|local| GlobalId::from_usize_unchecked((base + local) as usize))
                    .collect()
            };
            let undefined = rebase(undefined);
            let tls_candidates = rebase(tls_candidates);
            (map, errors, positional_history, undefined, tls_candidates)
        })
        .collect::<Vec<_>>();
    let mut positional_history = Vec::new();
    let mut undefined = Vec::new();
    let mut tls_candidates = Vec::new();
    let shards = merged_shards
        .into_iter()
        .map(|(map, shard_errors, history, shard_undefined, shard_tls)| {
            errors.extend(shard_errors);
            positional_history.extend(history);
            undefined.extend(shard_undefined);
            tls_candidates.extend(shard_tls);
            map
        })
        .collect();
    // SAFETY: shard prefix sums partition [0, acc), each shard moved its full local vector into its assigned range, and all workers have joined.
    let globals = unsafe { globals.assume_init() };
    file_globals.par_iter_mut().for_each(|symbols| {
        for value in symbols.iter_mut() {
            value.rebase_in_place(&shard_base);
        }
    });
    let file_globals = file_globals
        .into_iter()
        .map(bytemuck::cast_slice_mut)
        .collect();
    Ok(MergedResolution {
        name_hash_keys,
        globals,
        file_globals,
        shards,
        errors,
        positional_history,
        has_common,
        undefined,
        tls_candidates,
    })
}
/// Install definitions supplied outside object symbol tables before ordinary
/// undefined-name classification.
fn inject_explicit_definitions<'link>(
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    name_hash_keys: &NameHashKeys,
    inputs: ExplicitDefinitionInputs<'_, 'link>,
    errors: &mut Vec<String>,
    tls_candidates: &mut Vec<GlobalId>,
) -> FxHashMap<GlobalId, Definition> {
    let mut originals = FxHashMap::default();
    inputs.storage.with_arena(|arena| {
        for (name, value) in inputs.defsyms {
            let name = arena.aligned_copy(name.as_bytes());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            global.def = Definition::Absolute {
                value: *value,
                size: 0,
                sym_type: 0,
                version_name: false,
            };
            global.value = SymbolValue::resolved(*value);
            global.rank = RANK_STRONG;
        }
        let (just_symbols, gnu) = inputs.just_symbols;
        for symbol in just_symbols {
            let name = arena.aligned_copy(&symbol.name);
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            let files = inputs.files;
            errors.extend(bald_resolve_defsym::bind_just_symbol(
                global, symbol, files, gnu,
            ));
            if let Definition::Absolute { sym_type, .. } = global.def
                && tls_mismatch(global.tls, sym_type == STT_TLS)
            {
                tls_candidates.push(index);
            }
        }
        for node in inputs.version_nodes {
            let Some(name) = &node.name else { continue };
            let name = arena.aligned_copy(name.as_slice());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            let borrowed = bald_resolve_defsym::JustSymbol {
                name: Vec::new(),
                value: 0,
                absolute: true,
                size: 0,
                sym_type: bald_elf_types::STT_OBJECT,
                visibility: 0,
            };
            if let Some(error) =
                bald_resolve_defsym::bind_just_symbol(global, &borrowed, inputs.files, true)
            {
                errors.push(error.replace("a --just-symbols file", "the version script"));
            } else if let Definition::Absolute { version_name, .. } = &mut global.def {
                *version_name = true;
            }
        }
        // -u/--require-defined is a strong reference in its own right.
        for name in inputs.undefined {
            let name = arena.aligned_copy(name.as_bytes());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            if global.strong_ref.is_none() {
                global.strong_ref = Some(StrongReference::Forced);
            }
            if global.rank == RANK_UNDEF {
                // A command-line requirement survives collection of every object section that happened to reference the same name.
                global.strong_ref = Some(StrongReference::Forced);
            }
        }
        let mut taken = FxHashSet::default();
        for &(name, provide, _hidden) in inputs.script_symbols {
            if provide {
                if lookup_gidx(shards, name_hash_keys, name).is_none()
                    && inputs.dsos.iter().any(|d| {
                        d.defs.contains_key(name)
                            || d.refs.iter().any(|r| {
                                r.kind != bald_dynamic::DsoRefKind::Needed
                                    && !r.versioned
                                    && r.name == name
                            })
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
                    if start_stop_target(name).is_some()
                        && let Some(visibility) = inputs.marker_visibility
                        && global.visibility == 0
                    {
                        global.visibility = visibility;
                    }
                    taken.insert(name);
                }
            } else {
                let name = arena.aligned_copy(name);
                let index = intern_extra(shards, globals, name_hash_keys, name);
                let global = &mut globals[index.index()];
                if !matches!(
                    global.def,
                    Definition::LinkerDefined | Definition::WeakUndef | Definition::DeferredUndef
                ) {
                    originals.entry(index).or_insert(global.def);
                }
                global.def = Definition::LinkerDefined;
                global.rank = RANK_STRONG;
            }
        }
        // Take up PROVIDEs transitively read by the script.
        let reads = inputs.script_reads;
        let mut work: Vec<&[u8]> = reads.always.clone();
        for (name, read) in &reads.provides {
            if taken.contains(name) {
                work.extend(read);
            }
        }
        let assigned: FxHashSet<&[u8]> = (inputs.script_symbols.iter())
            .filter(|(_, provide, _)| !provide)
            .map(|(name, ..)| *name)
            .collect();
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
        // Apply HIDDEN and PROVIDE_HIDDEN visibility.
        for &(name, provide, hidden) in inputs.script_symbols {
            if hidden
                && (!provide || taken.contains(name))
                && let Some(index) = lookup_gidx(shards, name_hash_keys, name)
            {
                let visibility = &mut globals[index.index()].visibility;
                *visibility = if *visibility == 0 {
                    2
                } else {
                    (*visibility).min(2)
                };
            }
        }
    });
    originals
}
/// Bind names left undefined after object resolution to DSOs, synthetic
/// linker definitions, deferred TLS, or the diagnostics pass.
fn classify_undefined<'link>(
    globals: &mut [Global<'link>],
    candidates: &[GlobalId],
    inputs: UndefinedBindingInputs<'_, 'link>,
) -> UndefinedClassification<'link> {
    let dso_lookup = |name: &[u8], weak: bool| -> Option<Definition> {
        for (index, dso) in inputs.dsos.iter().enumerate() {
            if let Some(definition) = dso.defs.get(name) {
                return Some(Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(index)),
                    sym_type: definition.import_type(),
                    size: definition.size,
                    weak,
                });
            }
        }
        None
    };
    // Collect sparse undefineds and possible marker targets together. Search
    // lazily, only if classification actually asks about a section marker.
    let mut marker_names = Vec::new();
    let undefined: Vec<usize> = candidates
        .iter()
        .map(|global| global.index())
        .filter(|&index| globals[index].rank == RANK_UNDEF)
        .inspect(|&index| {
            let name = globals[index].name;
            let physical = inputs
                .phys_start_stop
                .then(|| phys_start_stop_target(name))
                .flatten();
            for section in [start_stop_target(name), physical].into_iter().flatten() {
                marker_names.push(section);
            }
        })
        .collect();
    let mut alloc_section_names: Option<FxHashSet<&'link [u8]>> = None;
    let mut have_section = |name: &[u8]| {
        alloc_section_names
            .get_or_insert_with(|| section_names::present(inputs.files, &marker_names))
            .contains(name)
    };
    let mut start_stop_defined = Vec::new();
    let mut start_stop_renamed = Vec::new();
    let mut output_names: Option<Vec<&'link [u8]>> = None;
    // `-z start-stop-visibility`: protected unless asked otherwise. The more constraining of
    // it and a reference's own (internal 1 < hidden 2 < protected 3; default 0 none) wins.
    let marker = inputs.symbols.start_stop_visibility.unwrap_or(3);
    let marker_visibility = |reference: u8| match (reference, marker) {
        (0, marker) => marker,
        (reference, 0) => reference,
        (reference, marker) => reference.min(marker),
    };
    let mut strong_dynamic_references = Vec::new();
    let mut tls_candidates = Vec::new();
    // The form of the target's relocation records, which names the bounds of its IRELATIVE table (`__rel_iplt_*` or `__rela_iplt_*`).
    let arch = (inputs.files.iter()).find_map(|file| Arch::from_machine(file.e_machine));
    let rela = arch.is_none_or(Arch::uses_rela);
    for index in undefined {
        let global = &mut globals[index];
        if inputs.symbols.ld_lld
            && global.lost_copy == bald_resolve_types::LostCopy::Weak
            && global.strong_ref != Some(StrongReference::Forced)
        {
            global.strong_ref = None;
        }
        let index = GlobalId::from_usize_unchecked(index);
        let weak_unresolved = inputs.symbols.weak_unresolved;
        let weak_ref = global.strong_ref.is_none();
        if defines_reserved(global.name, rela, inputs.standard_symbols)
            && !(inputs.symbols.ld_lld && global.name == b"__etext")
            && (global.name != b"_DYNAMIC" || inputs.dynamic)
            && (!inputs.shared || global.name != b"__global_pointer$")
            && (!(inputs.shared || inputs.pic)
                || !matches!(
                    global.name,
                    b"__rela_iplt_start"
                        | b"__rela_iplt_end"
                        | b"__rel_iplt_start"
                        | b"__rel_iplt_end"
                ))
            && (!(inputs.shared && !inputs.symbols.ld_lld)
                || !matches!(
                    global.name,
                    b"__executable_start"
                        | b"__dso_handle"
                        | b"__preinit_array_start"
                        | b"__preinit_array_end"
                        | b"__init_array_start"
                        | b"__init_array_end"
                        | b"__fini_array_start"
                        | b"__fini_array_end"
                ))
        {
            global.def = Definition::LinkerDefined;
        } else if start_stop_target(global.name).is_some_and(&mut have_section) {
            global.def = Definition::LinkerDefined;
            global.visibility = marker_visibility(global.visibility);
            start_stop_defined.push(index);
        } else if inputs.symbols.start_stop_all
            && let Some(suffix) = start_stop_suffix(global.name)
            && let Some(&section) = output_names
                .get_or_insert_with(|| alloc_output_names(inputs.files))
                .iter()
                .find(|&&section| start_stop_spells(section, suffix))
        {
            // Diagnose collected markers too; only identifier sections are GC roots.
            global.def = Definition::LinkerDefined;
            global.visibility = marker_visibility(global.visibility);
            start_stop_defined.push(index);
            if section != suffix {
                start_stop_renamed.push((suffix, section));
            }
        } else if inputs.phys_start_stop
            && phys_start_stop_target(global.name).is_some_and(&mut have_section)
        {
            // Bounds like `__start_`, but of the load image; nothing for the
            // collector to keep alive through them.
            global.def = Definition::LinkerDefined;
            if global.visibility == 0 {
                global.visibility = 3;
            }
        } else if (global.visibility == 0 || inputs.relocatable)
            && let Some(dynamic) = dso_lookup(global.name, weak_ref)
        {
            if let Definition::Dynamic { sym_type, .. } = dynamic
                && tls_mismatch(global.tls, sym_type == STT_TLS)
            {
                tls_candidates.push(index);
            }
            global.def = dynamic;
            if matches!(global.strong_ref, Some(StrongReference::File(_))) {
                strong_dynamic_references.push(index);
            }
        } else if (global.visibility == 0 || inputs.relocatable)
            // i386 spells it with three underscores; s390x calls `__tls_get_offset`.
            && (matches!(global.name, b"__tls_get_addr" | b"___tls_get_addr")
                || (global.name == b"__tls_get_offset" && arch == Some(Arch::S390x)))
            && !inputs.shared
            && !weak_ref
            // LLD settles it to zero, as any other, when undefined symbols are waived.
            && !(inputs.symbols.ld_lld && (inputs.undef_action != UndefAction::Fail
                || matches!(inputs.unresolved, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles)))
        {
            global.def = Definition::DeferredUndef;
        } else if (global.visibility == 0 || inputs.relocatable)
            && inputs.shared
            // A versioned reference names a version no provider defined,
            // so it cannot become an import (its verneed has no file). A
            // relocatable output keeps it undefined, versioned, as ld does.
            && (inputs.relocatable || bald_byte_search::find(b'@', global.name).is_none())
            // `-z defs` (sparing weak references) and report-all refuse undefined symbols
            // unless waived or only warned about; the rest are the loader's, as in ld and lld.
            && (inputs.relocatable || inputs.undef_action != UndefAction::Fail
                || ((!inputs.no_undefined || weak_ref || weak_unresolved
                    || matches!(inputs.unresolved, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles))
                    && !matches!(inputs.unresolved, Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs)))
            // `-z nodynamic-undefined-weak`: a weak reference nothing
            // defines is settled to zero here, not left for the loader.
            && !(weak_ref && inputs.symbols.dynamic_undefined_weak == Some(false))
        {
            global.def = Definition::Dynamic {
                source: DynamicSource::UNRESOLVED,
                sym_type: global.undef_type,
                size: 0,
                weak: weak_ref || weak_unresolved,
            };
            if weak_unresolved {
                global.strong_ref = None;
            } else if matches!(global.strong_ref, Some(StrongReference::File(_))) {
                strong_dynamic_references.push(index);
            }
        } else if weak_unresolved {
            // gold: what nothing defines is a weak reference.
            global.strong_ref = None;
        }
    }
    UndefinedClassification {
        start_stop_defined,
        strong_dynamic_references,
        start_stop_renamed,
        tls_candidates,
    }
}
/// Confirm unresolved candidates are actually relocation-referenced, then
/// apply the requested ignore/warn/report/fail policy.
fn diagnose_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    candidates: Vec<(GlobalId, Option<StrongReference>, u8)>,
    globals: &[Global<'link>],
    file_globals: &[&'link mut [GlobalId]],
    inputs: UndefinedDiagnosticInputs<'_, 'link>,
    strong_dynamic_references: &mut Vec<GlobalId>,
    errors: &mut Vec<String>,
) {
    if candidates.is_empty() {
        return;
    }
    // Only candidate globals matter. Mark them, then find their live and discarded
    // references with one parallel pass over each file's relocations.
    // 2 marks a weak definition lost with a discarded COMDAT copy: only
    // references through the losing file's own definition count.
    let mut candidate = vec![0u8; globals.len()];
    for &(index, reference, _) in &candidates {
        let global = &globals[index.index()];
        candidate[index.index()] =
            if reference.is_none() && global.lost_copy == bald_resolve_types::LostCopy::Weak {
                2
            } else {
                1
            };
    }
    let (referenced, discarded_references) =
        bald_undefined_references::collect(bald_undefined_references::Inputs {
            files: inputs.files,
            file_globals,
            discarded: inputs.discarded,
            candidate: &candidate,
            script: inputs.script,
            ld_lld: inputs.ld_lld,
            need_dead: candidates.iter().any(|&(_, _, visibility)| visibility != 0),
            debug: inputs.debug,
        });
    let mut warnings = Vec::new();
    let mut reports = Vec::new();
    for (index, reference, visibility) in candidates {
        let global = &globals[index.index()];
        // A --defsym alias may have defined this name after classification.
        if global.rank != RANK_UNDEF {
            continue;
        }
        let Some(reference) = reference else {
            if let Some(&file) = referenced.get(&index) {
                errors.push(format!(
                    "undefined symbol: {}\n>>> referenced by {}",
                    diagnostics.symbol(global.name),
                    inputs.files[file].name
                ));
            }
            continue;
        };
        // A plain -u only roots extraction and collection; ld and mold leave
        // an unsatisfied one undefined without complaint. A live reference
        // from an object is still one, as in ld and lld.
        let reference = match (reference, referenced.get(&index)) {
            (StrongReference::Forced, _)
                if inputs
                    .require_defined
                    .iter()
                    .any(|name| name.as_bytes() == global.name) =>
            {
                reference
            }
            (StrongReference::Forced, Some(&file)) => {
                StrongReference::File(FileId::from_usize_unchecked(file))
            }
            (StrongReference::Forced, None) => continue,
            (reference, _) => reference,
        };
        if matches!(reference, StrongReference::File(_))
            && !referenced.contains_key(&index)
            && (visibility == 0 || inputs.ld_lld || discarded_references.contains(&index))
        {
            strong_dynamic_references
                .extend(matches!(global.def, Definition::WeakUndef).then_some(index));
            continue;
        }
        if visibility != 0 {
            errors.push(format!(
                "{} symbol `{}` isn't defined",
                visibility_name(visibility),
                String::from_utf8_lossy(global.name)
            ));
            continue;
        }
        let referenced_by = match reference {
            StrongReference::Forced => "--require-defined",
            StrongReference::File(file) => inputs.files[file.index()].name,
        };
        // Like ld and lld: a shared library has no version requirement to record an
        // unprovided `name@VERSION` against, and GNU ld's `required symbol not defined`
        // is an error, whatever the policy; only a Forced reference left here is one.
        let unwaivable = matches!(reference, StrongReference::Forced)
            || (inputs.shared && bald_byte_search::find(b'@', global.name).is_some());
        let ignored = match inputs.unresolved {
            Unresolved::IgnoreAll => true,
            Unresolved::IgnoreInObjectFiles => {
                matches!(reference, StrongReference::File(_))
            }
            Unresolved::Default | Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs => false,
        } || inputs
            .ignore_unresolved
            .iter()
            .any(|name| name.as_bytes() == global.name);
        if ignored && !unwaivable {
            continue;
        }
        let text = format!(
            "undefined symbol: {}\n>>> referenced by {}",
            diagnostics.symbol(global.name),
            referenced_by
        );
        match inputs.undef_action {
            _ if unwaivable => errors.push(text),
            UndefAction::Fail => errors.push(text),
            UndefAction::Warn => warnings.push(text),
            UndefAction::ReportOnly => reports.push(text),
        }
    }
    warnings.sort();
    for text in warnings {
        diagnostics.warn(format_args!("{text}"));
    }
    reports.sort();
    for text in reports {
        if inputs.ld_lld {
            diagnostics.warn(format_args!("{text}"));
            continue;
        }
        eprintln!("bald: error: {text} (--noinhibit-exec: writing the output anyway)");
    }
}
/// Merge shards, rebase file indices, install explicit definitions and classify imports.
pub fn resolve_finish<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    mid: ResolveMid<'link>,
    inputs: ResolveInputs<'_, 'link>,
) -> Result<Resolution<'link>> {
    let ResolveInputs {
        storage,
        files,
        dsos,
        shared,
        dynamic,
        pic,
        relocatable,
        allocate_common,
        defsyms,
        defsym_aliases,
        undefined: undefined_names,
        wrap,
        no_undefined,
        unresolved,
        undef_action,
        symbols,
        just_symbols,
        script_symbols,
        script_reads,
        phys_start_stop,
        version_script,
        allow_multiple_definitions,
        lld_duplicates,
        standard_symbols,
    } = inputs;
    let version_nodes = version_script
        .filter(|_| dynamic && !relocatable && !symbols.ld_lld)
        .map_or(&[][..], |script| script.nodes.as_slice());
    // Bound pending insertions before filling the final global table.
    let spare = [
        defsyms.len(),
        just_symbols.0.len(),
        script_symbols.len(),
        script_reads.provides.len(),
        undefined_names.len(),
        defsym_aliases.len(),
        version_nodes
            .iter()
            .filter(|node| node.name.is_some())
            .count(),
    ]
    .into_iter()
    .fold(
        bald_resolve_types::STANDARD_LINKER_SYMBOLS
            .iter()
            .filter(|&&name| {
                standard_symbols
                    && !relocatable
                    && mid.lookup_def(name).is_none()
                    && dsos.iter().any(|dso| dso.defs.contains_key(name))
            })
            .count(),
        usize::saturating_add,
    );
    let MergedResolution {
        name_hash_keys,
        mut globals,
        mut file_globals,
        mut shards,
        mut errors,
        positional_history,
        has_common,
        mut undefined,
        mut tls_candidates,
    } = merge_mid(mid, spare)?;
    if standard_symbols && !relocatable && !shared && !symbols.ld_lld {
        for name in [b"_edata".as_slice(), b"__bss_start", b"_end"] {
            if let Some(index) = lookup_gidx(&shards, name_hash_keys, name) {
                globals[index.index()].def = Definition::LinkerDefined;
            }
        }
    }
    let merged_len = globals.len();
    if symbols.ld_lld {
        bald_resolve_wrappers::intern(storage, name_hash_keys, &mut shards, &mut globals, wrap);
    }
    // Explicit definitions and versioned input names need version folding.
    let may_version = !defsyms.is_empty()
        || !just_symbols.0.is_empty()
        || !script_symbols.is_empty()
        || files.iter().any(|file| file.versioned_globals);
    let original_script_defs = inject_explicit_definitions(
        &mut shards,
        &mut globals,
        name_hash_keys,
        ExplicitDefinitionInputs {
            dsos,
            storage,
            defsyms,
            just_symbols,
            files,
            script_symbols,
            script_reads,
            undefined: undefined_names,
            marker_visibility: (!symbols.ld_lld)
                .then_some(symbols.start_stop_visibility.unwrap_or(3)),
            version_nodes,
        },
        &mut errors,
        &mut tls_candidates,
    );
    // Aliases demand their targets, including linker-created bounds.
    storage.with_arena(|arena| {
        for (_, target) in defsym_aliases {
            let target = arena.aligned_copy(target.as_bytes());
            intern_extra(&mut shards, &mut globals, name_hash_keys, target);
        }
    });
    // Define DSO-provided standard bounds and DSO-referenced section markers.
    if !relocatable {
        let standard = (bald_resolve_types::STANDARD_LINKER_SYMBOLS.iter()).filter(|&&name| {
            standard_symbols
                && lookup_gidx(&shards, name_hash_keys, name).is_none()
                && dsos.iter().any(|dso| dso.defs.contains_key(name))
        });
        let dso_names = bald_dynamic::export_candidate_names(dsos, &[]);
        let markers = section_names::dso_markers(files, dso_names.into_iter());
        for name in standard.copied().chain(markers).collect::<Vec<_>>() {
            intern_extra(&mut shards, &mut globals, name_hash_keys, name);
        }
    }
    for dso in dsos.iter().filter(|dso| dso.has_variant_cc) {
        let definitions = dso
            .defs
            .iter()
            .filter_map(|(&name, symbol)| symbol.variant_cc.then_some(name));
        let references = dso
            .refs
            .iter()
            .filter_map(|symbol| symbol.variant_cc.then_some(symbol.name));
        for name in definitions.chain(references) {
            if let Some(global) = lookup_gidx(&shards, name_hash_keys, name) {
                globals[global.index()].variant_cc = true;
            }
        }
    }
    undefined.extend((merged_len..globals.len()).map(GlobalId::from_usize_unchecked));
    // `-r` preserves spellings for the final link, as GNU ld does.
    if may_version && !relocatable {
        bald_resolve_symver::fold_versions(
            &mut globals,
            &mut file_globals,
            bald_resolve_symver::SymverInputs {
                files,
                shards: &mut shards,
                name_hash_keys,
                version_script,
                allow_multiple_definitions,
                lld_duplicates,
                defsym_aliases,
                defsyms,
                tls_candidates: &mut tls_candidates,
            },
            &mut errors,
        );
    }

    let UndefinedClassification {
        mut start_stop_defined,
        strong_dynamic_references,
        start_stop_renamed,
        tls_candidates: dynamic_tls_candidates,
    } = classify_undefined(
        &mut globals,
        &undefined,
        UndefinedBindingInputs {
            files,
            dsos,
            shared,
            dynamic,
            pic,
            relocatable,
            no_undefined,
            unresolved,
            undef_action,
            symbols,
            phys_start_stop,
            standard_symbols,
        },
    );
    let (linker_aliases, alias_globals) = bald_resolve_defsym::resolve_defsym_aliases(
        storage,
        name_hash_keys,
        bald_resolve_defsym::DefsymAliases {
            aliases: defsym_aliases,
            relocatable,
            allocate_common,
            inherit_visibility: !symbols.ld_lld,
        },
        &mut shards,
        &mut globals,
        &mut start_stop_defined,
        &mut errors,
    );
    tls_candidates.extend(dynamic_tls_candidates);
    if !tls_candidates.is_empty() {
        bald_resolve_tls::diagnose_tls_mismatches(
            files,
            dsos,
            &globals,
            &file_globals,
            &tls_candidates,
            diagnostics.demangles(),
            &mut errors,
        );
    }

    if !errors.is_empty() {
        // Shards resolve in parallel, so duplicate-symbol diagnostics can be
        // produced in any order; sort for a stable, reproducible message.
        errors.sort();
        bail!("{}", diagnostics.apply_error_limit(errors).join("\n"));
    }

    Ok(Resolution {
        original_script_defs,
        rejected_symbols: bald_resolve_types::RejectedSymbols::default(),
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        name_hash_keys,
        file_globals,
        shards,
        start_stop_defined,
        start_stop_renamed,
        linker_aliases,
        defsym_aliases: alias_globals,
        has_common,
        undefined_tail: globals.len(),
        undefined,
        positional_history,
        strong_dynamic_references,
        absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        globals,
    })
}

/// Diagnose references only after COMDAT selection and section garbage collection.
pub fn diagnose_live_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    resolution: &mut Resolution<'link>,
    inputs: UndefinedDiagnosticInputs<'_, 'link>,
) -> Result<()> {
    let indices = (resolution.undefined.iter().map(|global| global.index()))
        .chain(resolution.undefined_tail..resolution.globals.len());
    let warn = inputs.shared && inputs.undef_action != UndefAction::Fail;
    let refused =
        [Unresolved::ReportAll, Unresolved::IgnoreInSharedLibs].contains(&inputs.unresolved);
    let warn = warn && (inputs.no_undefined || refused);
    let candidates = indices
        .filter_map(|index| {
            let global = &resolution.globals[index];
            if inputs.ld_lld
                && global.lost_copy == bald_resolve_types::LostCopy::Weak
                && global.strong_ref != Some(StrongReference::Forced)
            {
                return None;
            }
            // A shared link leaves a missing name to the loader, but not a
            // `--require-defined` one.
            let import = matches!(global.def,
                Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED);
            // A required import, or one kept as its refusal is only a warning, is reported.
            let reported_import = import
                && ((warn && global.strong_ref.is_some())
                    || (matches!(global.strong_ref, Some(StrongReference::Forced))
                        && (inputs.require_defined.iter()).any(|n| n.as_bytes() == global.name)));
            if global.rank != RANK_UNDEF
                || !(matches!(global.def, Definition::WeakUndef) || reported_import)
            {
                return None;
            }
            // Like lld and GNU ld, even a weak reference to an unprovided `name@VERSION` is
            // an error: there is no file to record the requirement against.
            let reference = match global.strong_ref {
                Some(reference) => Some(reference),
                None if bald_byte_search::find(b'@', global.name).is_some() => None,
                // Only the lost copy's own references: the relocation scan
                // counts just those made through a defined symbol.
                None if !inputs.ld_lld
                    && global.lost_copy == bald_resolve_types::LostCopy::Weak =>
                {
                    None
                }
                None => return None,
            };
            Some((
                GlobalId::from_usize_unchecked(index),
                reference,
                global.visibility,
            ))
        })
        .collect();
    let mut errors = Vec::new();
    diagnose_undefined(
        diagnostics,
        candidates,
        &resolution.globals,
        &resolution.file_globals,
        inputs,
        &mut resolution.strong_dynamic_references,
        &mut errors,
    );
    if !errors.is_empty() {
        errors.sort();
        bail!("{}", diagnostics.apply_error_limit(errors).join("\n"));
    }
    Ok(())
}
